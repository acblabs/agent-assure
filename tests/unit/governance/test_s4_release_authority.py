"""Isolated release-authority verification with native synthetic signatures."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agent_assure.schema.v1_digest_graph import (
    V1DigestGraph,
    V1DigestNode,
    V1DigestSubject,
    V1HistoricalDependency,
)
from agent_assure.schema.v1_release import (
    ReleaseCandidateBinding,
    ReleaseExternalReference,
    ReleaseSourceTicketClosure,
)
from scripts import verify_s4_release_authority as verifier

_PLAN_PRINCIPAL = "acblabs"
_REVIEWER = "acblabs-current011-senior-engineer-01"
_PLAN_NAMESPACE = "agent-assure-s4-release-plan-v1"
_REVIEW_NAMESPACE = "agent-assure-s4-source-closure-v1"
_PLAN_DOMAIN = "agent-assure/preview-release-entry-binding-signed-payload/v1"
_RECEIPT_DOMAIN = "agent-assure/source-ticket-completion-signed-payload/v1"
_CLOSURE_DOMAIN = "agent-assure/source-ticket-closure/v1"
_SOURCE_TICKETS = ("V1-EVID-01", "V1-TRUST-02", "V1-IO-01", "V1-NUM-02", "V1-STAT-01")
_RELEASE_TICKETS = (*_SOURCE_TICKETS, "V1-DIST-01")
_VERSION = "1.0.0a4"
_MERGED = datetime(2027, 1, 2, 2, 15, 0, tzinfo=UTC)
_NOW = _MERGED + timedelta(hours=1)
_MODULE = Path(__file__).resolve().parents[3] / "scripts" / "verify_s4_release_authority.py"
_LOCK = _MODULE.parents[1] / "requirements.lock"
_PREVIEW_CONTRACT = "preview-publication/v1"
_PREVIEW_SCHEMA = _MODULE.parents[1] / "schemas" / "v1.0.0rc1" / "preview-publication.schema.json"


def _canonical(value: object) -> bytes:
    # Fixture strings are ASCII and the fixture uses no floating-point numbers.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _digest(original: bytes) -> str:
    return "sha256:" + hashlib.sha256(original).hexdigest()


def _frame(domain: str, payload: object) -> bytes:
    return _canonical({"domain": domain, "payload": payload})


@dataclass(frozen=True)
class Subject:
    pins: verifier.ReleasePins
    train: bytes
    manifest: bytes
    entry_original: bytes


@pytest.fixture(scope="module")
def subject() -> Subject:
    assert verifier.TICKETS == _SOURCE_TICKETS
    assert verifier.VERSION == _VERSION
    manifest = _canonical({"format": "agent-assure-preview-source-tree-manifest/1", "entries": []})
    source_sha = _digest(b"agent-assure:preview-source-tree-manifest/v1\x00" + manifest)
    row = {
        "sprint": "S4",
        "release": _VERSION,
        "package_version": _VERSION,
        "ticket_ids": list(_RELEASE_TICKETS),
        "preview_publication": {
            "source_ticket_ids": list(_SOURCE_TICKETS),
            "publication_ticket_id": "V1-DIST-01",
        },
    }
    train = _canonical({"entries": [row]})
    entry = {
        "contract_id": "release-entry-source-projection/v1",
        "sprint": "S4",
        "release": _VERSION,
        "package_version": _VERSION,
        "bound_release_plan_digest": _digest(train),
        "release_entry_ticket_ids": list(_RELEASE_TICKETS),
        "source_ticket_ids": list(_SOURCE_TICKETS),
        "publication_ticket_id": "V1-DIST-01",
        "source_commit": "1" * 40,
        "source_tree_digest": source_sha,
    }
    entry_original = _frame("agent-assure/release-entry-source-projection/v1", entry)
    pins = verifier.ReleasePins(
        source_commit="1" * 40,
        source_git_tree="2" * 40,
        source_manifest_sha256=_digest(manifest),
        source_tree_sha256=source_sha,
        release_plan_sha256=_digest(train),
        release_row_sha256=_digest(_canonical(row)),
        release_entry_sha256=_digest(entry_original),
    )
    return Subject(pins, train, manifest, entry_original)


@dataclass(frozen=True)
class Signers:
    executable: Path
    plan_key: Path
    reviewer_key: Path

    def sign(
        self, directory: Path, payload: bytes, key: Path, namespace: str, name: str
    ) -> verifier.SignedOriginal:
        payload_path = directory / f"{name}.json"
        payload_path.write_bytes(payload)
        _native(self.executable, "-Y", "sign", "-f", key, "-n", namespace, payload_path)
        signature = payload_path.with_suffix(".json.sig").read_bytes()
        return verifier.SignedOriginal(payload=payload, signature=signature)


def _native(executable: Path, *arguments: str | Path) -> None:
    environment = os.environ.copy()
    environment.pop("SSH_AUTH_SOCK", None)
    subprocess.run(
        [str(executable), *(str(argument) for argument in arguments)],
        capture_output=True,
        check=True,
        env=environment,
        timeout=15,
    )


@pytest.fixture(scope="module")
def signers(tmp_path_factory: pytest.TempPathFactory) -> Signers:
    executable = (
        Path(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe")
        if os.name == "nt"
        else Path("/usr/bin/ssh-keygen")
    )
    directory = tmp_path_factory.mktemp("s4-release-synthetic-keys")
    plan_key = directory / "plan"
    reviewer_key = directory / "reviewer"
    for key in (plan_key, reviewer_key):
        _native(executable, "-q", "-t", "ed25519", "-N", "", "-f", key)
    return Signers(executable, plan_key, reviewer_key)


def _enrolled_signer(key: Path, principal: str, role: str) -> dict[str, str]:
    public = key.with_suffix(".pub").read_text(encoding="ascii").split()[:2]
    key_blob = base64.b64decode(public[1], validate=True)
    fingerprint = base64.b64encode(hashlib.sha256(key_blob).digest()).decode("ascii").rstrip("=")
    return {
        "principal": principal,
        "public_key": " ".join(public),
        "fingerprint": "SHA256:" + fingerprint,
        "role": role,
        "custody_evidence_sha256": _digest(f"synthetic custody for {principal}".encode()),
    }


@pytest.fixture
def enrollment(subject: Subject, signers: Signers) -> dict[str, Any]:
    return {
        "format": "agent-assure-s4-release-authority/1",
        "status": "selected",
        "repository": "acblabs/agent-assure",
        "source_commit": subject.pins.source_commit,
        "source_git_tree": subject.pins.source_git_tree,
        "source_tree_sha256": subject.pins.source_tree_sha256,
        "release_plan_sha256": subject.pins.release_plan_sha256,
        "release_entry_sha256": subject.pins.release_entry_sha256,
        "verifier_sha256": _digest(_MODULE.read_bytes()),
        "native_ssh_keygen_sha256": _digest(signers.executable.read_bytes()),
        "requirements_lock_sha256": _digest(_LOCK.read_bytes()),
        "release_plan_signer": _enrolled_signer(
            signers.plan_key, _PLAN_PRINCIPAL, "release_plan_authority"
        ),
        "source_reviewer": _enrolled_signer(
            signers.reviewer_key, _REVIEWER, "independent_source_review"
        ),
        "source_review": [
            {
                "ticket_id": ticket,
                "competence_evidence_sha256": _digest(
                    f"synthetic competence for {ticket}".encode()
                ),
                "independence_evidence_sha256": _digest(
                    f"synthetic independence for {ticket}".encode()
                ),
                "authors": ["fixture-author"],
                "evidence_producers": ["fixture-producer"],
            }
            for ticket in _SOURCE_TICKETS
        ],
    }


def _expected_originals(pins: verifier.ReleasePins, enrollment_sha256: str) -> tuple[bytes, ...]:
    plan = _frame(
        _PLAN_DOMAIN,
        {
            "contract_id": "preview-release-entry-binding/v1",
            "sprint": "S4",
            "release": _VERSION,
            "package_version": _VERSION,
            "bound_release_plan_digest": pins.release_plan_sha256,
            "bound_release_entry_digest": pins.release_entry_sha256,
            "source_ticket_ids": list(_SOURCE_TICKETS),
            "release_plan_authority_trust_snapshot_digest": enrollment_sha256,
        },
    )
    receipts = tuple(
        _frame(
            _RECEIPT_DOMAIN,
            {
                "contract_id": "source-ticket-completion/v1",
                "ticket_id": ticket,
                "completion_status": "accepted",
                "source_commit": pins.source_commit,
                "source_tree_digest": pins.source_tree_sha256,
            },
        )
        for ticket in _SOURCE_TICKETS
    )
    return (plan, *receipts)


def _observation(raw: bytes) -> verifier.AuthorityObservation:
    return verifier.AuthorityObservation(
        protected_head="3" * 40,
        enrollment_commit="4" * 40,
        enrollment_pr=171,
        merged_at=_MERGED,
        original=raw,
    )


def _sign_inputs(
    directory: Path, subject: Subject, signers: Signers, enrollment_sha256: str
) -> verifier.ReleaseInputs:
    original_plan, *original_receipts = _expected_originals(subject.pins, enrollment_sha256)
    plan = signers.sign(directory, original_plan, signers.plan_key, _PLAN_NAMESPACE, "plan")
    closures = tuple(
        signers.sign(directory, payload, signers.reviewer_key, _REVIEW_NAMESPACE, f"receipt-{i}")
        for i, payload in enumerate(original_receipts)
    )
    return verifier.ReleaseInputs(subject.train, subject.manifest, plan, closures)


@dataclass(frozen=True)
class Evidence:
    inputs: verifier.ReleaseInputs
    authority: verifier.AuthorityObservation


@pytest.fixture
def evidence(
    tmp_path: Path, subject: Subject, signers: Signers, enrollment: dict[str, Any]
) -> Evidence:
    raw = _canonical(enrollment)
    return Evidence(_sign_inputs(tmp_path, subject, signers, _digest(raw)), _observation(raw))


def _verify(
    subject: Subject,
    signers: Signers,
    inputs: verifier.ReleaseInputs,
    observe: Callable[[], verifier.AuthorityObservation],
    clock: Callable[[], datetime] = lambda: _NOW,
) -> dict[str, Any]:
    return verifier.verify_release_authority(
        inputs, observe, signers.executable, clock=clock, pins=subject.pins
    )


def test_synthetic_signatures_and_both_closure_commitments(
    subject: Subject, signers: Signers, evidence: Evidence
) -> None:
    originals = _expected_originals(subject.pins, _digest(evidence.authority.original))
    assert verifier.signed_payloads(subject.pins, _digest(evidence.authority.original)) == originals
    calls: list[verifier.AuthorityObservation] = []

    def observe() -> verifier.AuthorityObservation:
        calls.append(evidence.authority)
        return evidence.authority

    result = _verify(subject, signers, evidence.inputs, observe)
    rows = [
        {"ticket_id": ticket, "receipt_digest": _digest(payload)}
        for ticket, payload in zip(_SOURCE_TICKETS, originals[1:], strict=True)
    ]
    external = _digest(
        _frame(
            _CLOSURE_DOMAIN,
            {"source_ticket_ids": list(_SOURCE_TICKETS), "completion_receipt_rows": rows},
        )
    )
    runtime = _digest(b"agent-assure:source-ticket-closure/v1\x00" + _canonical(rows))
    assert external != runtime
    assert result["external_closure_sha256"] == external
    assert result["runtime_closure_sha256"] == runtime
    assert [row["ticket_id"] for row in result["source_receipts"]] == list(_SOURCE_TICKETS)
    assert result["authorization_effect"] == "none"
    assert len(calls) == 2


@dataclass(frozen=True)
class _ConsumerResolver:
    scope: str
    originals: dict[str, bytes]

    def verify_subject(self, subject: V1DigestSubject) -> None:
        if subject.scope_digest != self.scope:
            raise ValueError("consumer scope mismatch")

    def verify_node(self, node: V1DigestNode) -> None:
        reference = node.reference
        if reference.kind != "external":
            raise ValueError("consumer expected an exact external original")
        raw = self.originals.get(reference.instance_id)
        if raw is None or reference.digest != _digest(raw):
            raise ValueError("consumer original did not resolve")

    def verify_historical(
        self,
        source: V1DigestSubject | V1DigestNode,
        target: V1DigestNode,
        ancestry_proof: V1DigestNode,
        binding: V1HistoricalDependency,
    ) -> None:
        raise ValueError("consumer fixture declares no historical dependencies")


def _consumer_graph(scope: str, bindings: dict[str, str]) -> V1DigestGraph:
    references = [
        {
            "kind": "external",
            "dependency_kind": "schema" if identity == _PREVIEW_CONTRACT else "trust",
            "instance_id": identity,
            "digest": digest,
            "digest_basis": "exact-file-bytes",
            "projection_domain": None,
        }
        for identity, digest in bindings.items()
    ]
    dependencies = [
        {"kind": "external", "target": ref, "binding_role": ref["dependency_kind"]}
        for ref in references
    ]
    nodes = [
        {"reference": ref, "scope_digest": None, "lineage_positions": [], "dependencies": []}
        for ref in references
    ]
    edges = [{"source": {"kind": "subject"}, "dependency": item} for item in dependencies]
    return V1DigestGraph.model_validate(
        {
            "subject": {
                "contract_id": _PREVIEW_CONTRACT,
                "instance_id": "s4-preview-fixture",
                "scope_digest": scope,
                "lineage_positions": [],
                "dependencies": sorted(dependencies, key=_canonical),
            },
            "nodes": sorted(nodes, key=_canonical),
            "edges": sorted(edges, key=_canonical),
        }
    )


def test_verified_report_reaches_scoped_runtime_closure_consumer(
    subject: Subject, signers: Signers, evidence: Evidence
) -> None:
    result = _verify(subject, signers, evidence.inputs, lambda: evidence.authority)
    scope = _digest(b"synthetic candidate scope")
    candidate = ReleaseCandidateBinding.model_validate(
        {
            "candidate_manifest_digest": _digest(b"synthetic candidate manifest"),
            "subject": {
                "candidate_id": "s4-preview-fixture",
                "package_version": _VERSION,
                "source_commit": result["source_commit"],
                "source_tree": result["source_git_tree"],
                "tenant_id": "fixture-tenant",
                "release_family_id": "stable-1.0",
            },
        }
    )
    assert candidate.subject.source_commit == subject.pins.source_commit
    assert candidate.subject.source_tree == subject.pins.source_git_tree
    enrollment_sha = result["enrollment_sha256"]
    originals = {
        _PREVIEW_CONTRACT: _PREVIEW_SCHEMA.read_bytes(),
        "enrollment": evidence.authority.original,
        "plan": evidence.inputs.plan.payload,
        "plan-signature": evidence.inputs.plan.signature,
    }
    bindings = {
        _PREVIEW_CONTRACT: _digest(originals[_PREVIEW_CONTRACT]),
        "enrollment": enrollment_sha,
        "plan": result["plan_payload_sha256"],
        "plan-signature": result["plan_signature_sha256"],
    }
    for role, contract, digest, original in (
        ("release_plan", "release-plan/v1", result["release_plan_sha256"], subject.train),
        (
            "release_entry",
            "release-entry-source-projection/v1",
            result["release_entry_sha256"],
            subject.entry_original,
        ),
    ):
        reference = ReleaseExternalReference.model_validate(
            {
                "role": role,
                "reference_contract_id": contract,
                "reference_digest": digest,
                "subject_digest": candidate.candidate_manifest_digest,
                "scope_digest": scope,
                "authority": {
                    "person_id": _PLAN_PRINCIPAL,
                    "key_id": result["release_plan_key_id"],
                    "role": "release_plan_authority",
                    "competence_scope": "s4-preview-fixture",
                    "scope_digest": scope,
                    "trust_snapshot_digest": enrollment_sha,
                    "authority_receipt_digest": enrollment_sha,
                    "signature_envelope_digest": result["plan_signature_sha256"],
                },
            }
        )
        assert reference.subject_digest == candidate.candidate_manifest_digest
        assert reference.scope_digest == scope
        originals[role] = original
        bindings[role] = reference.reference_digest
    resolved = []
    for row, original in zip(result["source_receipts"], evidence.inputs.closures, strict=True):
        ticket, digest, signature = row["ticket_id"], row["receipt_digest"], row["signature_sha256"]
        runtime = ReleaseSourceTicketClosure.model_validate(
            {
                "ticket_id": ticket,
                "receipt_digest": digest,
                "source_commit": candidate.subject.source_commit,
                "source_tree": candidate.subject.source_tree,
                "accepted_status": "accepted",
                "receipt": {
                    "role": "source_ticket_completion",
                    "reference_contract_id": "source-ticket-completion/v1",
                    "reference_digest": digest,
                    "subject_digest": candidate.candidate_manifest_digest,
                    "scope_digest": scope,
                    "authority": {
                        "person_id": _REVIEWER,
                        "key_id": result["receipt_reviewer_key_id"],
                        "role": "independent_source_review",
                        "competence_scope": "s4-preview-fixture",
                        "scope_digest": scope,
                        "trust_snapshot_digest": enrollment_sha,
                        "authority_receipt_digest": enrollment_sha,
                        # The fixture resolves this slot against the exact detached original.
                        "signature_envelope_digest": signature,
                    },
                },
            }
        )
        resolved.append(runtime)
        originals[ticket] = original.payload
        originals[f"signature-{ticket}"] = original.signature
        bindings[ticket] = runtime.receipt_digest
        bindings[f"signature-{ticket}"] = runtime.receipt.authority.signature_envelope_digest
    rows = [{"ticket_id": row.ticket_id, "receipt_digest": row.receipt_digest} for row in resolved]
    assert result["ordered_release_ticket_ids"] == list(_RELEASE_TICKETS)
    assert result["runtime_closure_sha256"] == _digest(
        b"agent-assure:source-ticket-closure/v1\x00" + _canonical(rows)
    )
    graph = _consumer_graph(scope, bindings)
    graph.require_resolved(_ConsumerResolver(scope, originals))
    with pytest.raises(ValueError, match="consumer scope mismatch"):
        graph.require_resolved(_ConsumerResolver(_digest(b"another scope"), originals))
    with pytest.raises(ValueError, match="consumer original did not resolve"):
        graph.require_resolved(_ConsumerResolver(scope, {**originals, "plan": b"changed"}))


@pytest.mark.parametrize("change", ["trailing-newline", "missing", "duplicate", "reordered"])
def test_reject_changed_original_or_receipt_roster(
    subject: Subject, signers: Signers, evidence: Evidence, change: str
) -> None:
    inputs = evidence.inputs
    closures = inputs.closures
    if change == "trailing-newline":
        inputs = replace(inputs, plan=replace(inputs.plan, payload=inputs.plan.payload + b"\n"))
    elif change == "missing":
        inputs = replace(inputs, closures=closures[:-1])
    elif change == "duplicate":
        inputs = replace(inputs, closures=(*closures[:-1], closures[0]))
    else:
        inputs = replace(inputs, closures=(closures[1], closures[0], *closures[2:]))
    with pytest.raises(ValueError):
        _verify(subject, signers, inputs, lambda: evidence.authority)


@pytest.mark.parametrize("change", ["wrong-key", "wrong-namespace", "other-receipt"])
def test_native_verification_rejects_signature_substitution(
    tmp_path: Path, subject: Subject, signers: Signers, evidence: Evidence, change: str
) -> None:
    inputs = evidence.inputs
    if change == "wrong-key":
        plan = signers.sign(
            tmp_path, inputs.plan.payload, signers.reviewer_key, _PLAN_NAMESPACE, "wrong-plan-key"
        )
        inputs = replace(inputs, plan=plan)
    elif change == "wrong-namespace":
        receipt = signers.sign(
            tmp_path,
            inputs.closures[0].payload,
            signers.reviewer_key,
            _PLAN_NAMESPACE,
            "wrong-receipt-namespace",
        )
        inputs = replace(inputs, closures=(receipt, *inputs.closures[1:]))
    else:
        receipt = replace(inputs.closures[0], signature=inputs.closures[1].signature)
        inputs = replace(inputs, closures=(receipt, *inputs.closures[1:]))
    with pytest.raises(ValueError):
        _verify(subject, signers, inputs, lambda: evidence.authority)


@pytest.mark.parametrize(
    "change",
    ["revoked", "wrong-role", "same-key", "reviewer-authored", "reviewer-produced", "extra"],
)
def test_reject_ineligible_enrollment_even_when_frames_have_valid_signatures(
    tmp_path: Path,
    subject: Subject,
    signers: Signers,
    enrollment: dict[str, Any],
    change: str,
) -> None:
    if change == "revoked":
        enrollment["status"] = "revoked"
    elif change == "wrong-role":
        enrollment["source_reviewer"]["role"] = "release_plan_authority"
    elif change == "same-key":
        enrollment["source_reviewer"] = _enrolled_signer(
            signers.plan_key, _REVIEWER, "independent_source_review"
        )
    elif change == "reviewer-authored":
        enrollment["source_review"][0]["authors"].append(_REVIEWER)
    elif change == "reviewer-produced":
        enrollment["source_review"][1]["evidence_producers"].append(_REVIEWER)
    else:
        enrollment["unexpected"] = True
    raw = _canonical(enrollment)
    inputs = _sign_inputs(tmp_path, subject, signers, _digest(raw))
    with pytest.raises(ValueError):
        _verify(subject, signers, inputs, lambda: _observation(raw))


@pytest.mark.parametrize("delta", [-timedelta(seconds=1), timedelta(days=30)])
def test_authority_validity_is_half_open(
    subject: Subject, signers: Signers, evidence: Evidence, delta: timedelta
) -> None:
    with pytest.raises(ValueError):
        _verify(
            subject, signers, evidence.inputs, lambda: evidence.authority, lambda: _MERGED + delta
        )


def test_observations_must_agree_after_native_verification(
    subject: Subject, signers: Signers, evidence: Evidence
) -> None:
    later = replace(evidence.authority, protected_head="5" * 40)
    observations = iter((evidence.authority, later))
    with pytest.raises(ValueError):
        _verify(subject, signers, evidence.inputs, lambda: next(observations))


def test_malformed_json_cannot_match_exact_projection(
    subject: Subject, signers: Signers, evidence: Evidence
) -> None:
    train = b'{"entries":[],"entries":[]}'
    changed = replace(subject, pins=replace(subject.pins, release_plan_sha256=_digest(train)))
    with pytest.raises(ValueError):
        _verify(
            changed,
            signers,
            replace(evidence.inputs, release_train=train),
            lambda: evidence.authority,
        )


def _git(repo: Path, *arguments: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *arguments],
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return result.stdout.strip()


def _fixture_commit(repo: Path, name: str) -> str:
    _git(repo, "add", "--all")
    _git(
        repo,
        "-c",
        "user.name=S4 Synthetic Fixture",
        "-c",
        "user.email=s4-synthetic@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-qm",
        name,
    )
    return _git(repo, "rev-parse", "HEAD")


@pytest.mark.parametrize("fault", [None, "wrong-enrollment-merger", "revoked"])
def test_live_authority_authenticates_its_separate_introducing_merge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    subject: Subject,
    enrollment: dict[str, Any],
    fault: str | None,
) -> None:
    _git(tmp_path, "init", "-q", "--initial-branch=main")
    (tmp_path / "source.txt").write_bytes(b"synthetic source\n")
    source = _fixture_commit(tmp_path, "Fixture source")
    tree = _git(tmp_path, "rev-parse", "HEAD^{tree}")
    pins = replace(subject.pins, source_commit=source, source_git_tree=tree)
    monkeypatch.setattr(verifier, "PINNED", pins)
    enrollment["source_commit"] = source
    enrollment["source_git_tree"] = tree
    if fault == "revoked":
        enrollment["status"] = "revoked"

    owner_state = tmp_path / verifier.policy.OWNER_STATE
    owner_state.parent.mkdir(parents=True)
    owner_state.write_bytes(b'{"synthetic_owner_state":true}')
    owner_commit = _fixture_commit(tmp_path, "Fixture owner state")
    profile = tmp_path / verifier.ENROLLMENT_PATH
    profile.parent.mkdir(parents=True, exist_ok=True)
    profile_original = _canonical(enrollment)
    profile.write_bytes(profile_original)
    implementation = tmp_path / verifier.VERIFIER_PATH
    implementation.parent.mkdir(parents=True, exist_ok=True)
    implementation.write_bytes(_MODULE.read_bytes())
    (tmp_path / "requirements.lock").write_bytes(_LOCK.read_bytes())
    enrollment_commit = _fixture_commit(tmp_path, "Fixture enrollment")
    (tmp_path / "unrelated.txt").write_bytes(b"unrelated fixture change\n")
    head = _fixture_commit(tmp_path, "Fixture later protected head")
    _git(tmp_path, "update-ref", verifier.policy.PROTECTED_REF, head)

    repo_api = "repos/acblabs/agent-assure"
    merged_at = _MERGED.isoformat()
    base = {
        "ref": "main",
        "repo": {"full_name": "acblabs/agent-assure", "node_id": verifier.REPOSITORY_NODE},
    }
    rows: dict[str, object] = {
        repo_api: {"node_id": verifier.REPOSITORY_NODE},
        f"{repo_api}/branches/main": {"name": "main", "protected": True, "commit": {"sha": head}},
        f"{repo_api}/rules/branches/main": [{"type": "pull_request"}],
    }
    for commit, number, login in (
        (owner_commit, 170, "acblabs"),
        (
            enrollment_commit,
            171,
            "fixture-other-merger" if fault == "wrong-enrollment-merger" else "acblabs",
        ),
    ):
        record = {"number": number, "merged_at": merged_at, "merge_commit_sha": commit}
        rows[f"{repo_api}/commits/{commit}/pulls?per_page=100"] = [record]
        rows[f"{repo_api}/pulls/{number}"] = {
            **record,
            "merged": True,
            "merged_by": {"login": login},
            "base": base,
        }

    def api(path: str) -> bytes:
        return _canonical(rows[path])

    if fault is not None:
        with pytest.raises(ValueError):
            verifier.read_live_authority(tmp_path, api)
    else:
        selected = verifier.read_live_authority(tmp_path, api)
        assert selected == verifier.AuthorityObservation(
            protected_head=head,
            enrollment_commit=enrollment_commit,
            enrollment_pr=171,
            merged_at=_MERGED,
            original=profile_original,
        )
