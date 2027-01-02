"""Verify Sprint 4's exact release-plan binding and five detached source receipts.

The command reads the enrollment from authenticated protected Git history. Its
output records verified source evidence for the publication authority adapter.
Deployment must separately select the verifier and the adapter's graph bindings.
The command accepts no signing material and performs no release writes.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Literal

from pydantic import Field

from scripts import v1_development_owner_access as owner
from scripts import v1_development_policy as policy
from scripts.v1_development_wire import FrozenStrictModel, canonical_bytes, json_object

REPOSITORY = "acblabs/agent-assure"
REPOSITORY_NODE = "R_kgDOTFjuOg"
ENROLLMENT_PATH = (
    "docs/governance/v1/revision-6.6/design/s4-alpha-release-plan-and-closure-authority.json"
)
VERIFIER_PATH = "scripts/verify_s4_release_authority.py"
VERSION = "1.0.0a4"
TICKETS = ("V1-EVID-01", "V1-TRUST-02", "V1-IO-01", "V1-NUM-02", "V1-STAT-01")
PUBLICATION_TICKET = "V1-DIST-01"
PLAN_NAMESPACE = "agent-assure-s4-release-plan-v1"
RECEIPT_NAMESPACE = "agent-assure-s4-source-closure-v1"
REVIEWER = "acblabs-current011-senior-engineer-01"
PLAN_DOMAIN = "agent-assure/preview-release-entry-binding-signed-payload/v1"
RECEIPT_DOMAIN = "agent-assure/source-ticket-completion-signed-payload/v1"
CLOSURE_DOMAIN = "agent-assure/source-ticket-closure/v1"
MANIFEST_FRAME = b"agent-assure:preview-source-tree-manifest/v1\x00"
RUNTIME_CLOSURE_FRAME = b"agent-assure:source-ticket-closure/v1\x00"
MAX_SIGNATURE = 8_192
MAX_PAYLOAD = 4_096
MAX_ENROLLMENT = 32_768
MAX_PROJECTION = 1_048_576

Digest = Annotated[str, Field(pattern=r"^sha256:[a-f0-9]{64}$")]
Oid = Annotated[str, Field(pattern=r"^[a-f0-9]{40}$")]
Principal = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")]
Armor = re.compile(
    rb"-----BEGIN SSH SIGNATURE-----\r?\n"
    rb"(?:[A-Za-z0-9+/=]{1,76}\r?\n)+"
    rb"-----END SSH SIGNATURE-----\r?\n?"
)
ED25519_HEADER = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"


@dataclass(frozen=True)
class ReleasePins:
    source_commit: str
    source_git_tree: str
    source_manifest_sha256: str
    source_tree_sha256: str
    release_plan_sha256: str
    release_row_sha256: str
    release_entry_sha256: str


PINNED = ReleasePins(
    source_commit="11e632ab9db313da7487713e5e49f9b6e59fdbb4",
    source_git_tree="d9193694f8ba391fddc4d832127557ecc8b60c89",
    source_manifest_sha256="sha256:f99286cb2da45777504fcb0c989924f0ed36112a76ca7bc041ff770e742bc192",
    source_tree_sha256="sha256:e424f6b97f70a916b1915827f96ed2856c4925f90a3e863f2d64811974951496",
    release_plan_sha256="sha256:497d4d1e78e63381fa08019a201b8742c1511933a30a0e4acb8989646272fffe",
    release_row_sha256="sha256:71c6c8f4515bf1ed69348fbc95c8bc02fc787cb412bfe83881b2882b6fec82f5",
    release_entry_sha256="sha256:80032b757bd41e5dd4e289debd9adae42337901f90254a01addc51d0774dba2c",
)


@dataclass(frozen=True)
class SignedOriginal:
    payload: bytes
    signature: bytes


@dataclass(frozen=True)
class ReleaseInputs:
    release_train: bytes
    source_manifest: bytes
    plan: SignedOriginal
    closures: tuple[SignedOriginal, ...]


@dataclass(frozen=True)
class AuthorityObservation:
    protected_head: str
    enrollment_commit: str
    enrollment_pr: int
    merged_at: datetime
    original: bytes


class Signer(FrozenStrictModel):
    principal: Principal
    public_key: Annotated[str, Field(min_length=1, max_length=256)]
    fingerprint: Annotated[str, Field(pattern=r"^SHA256:[A-Za-z0-9+/]{43}$")]
    role: Literal["release_plan_authority", "independent_source_review"]
    custody_evidence_sha256: Digest


class ReviewAssignment(FrozenStrictModel):
    ticket_id: str
    competence_evidence_sha256: Digest
    independence_evidence_sha256: Digest
    authors: Annotated[tuple[Principal, ...], Field(min_length=1, max_length=32)]
    evidence_producers: Annotated[tuple[Principal, ...], Field(min_length=1, max_length=32)]


class Enrollment(FrozenStrictModel):
    format: Literal["agent-assure-s4-release-authority/1"]
    status: Literal["selected"]
    repository: Literal["acblabs/agent-assure"]
    source_commit: Oid
    source_git_tree: Oid
    source_tree_sha256: Digest
    release_plan_sha256: Digest
    release_entry_sha256: Digest
    verifier_sha256: Digest
    native_ssh_keygen_sha256: Digest
    requirements_lock_sha256: Digest
    release_plan_signer: Signer
    source_reviewer: Signer
    source_review: Annotated[tuple[ReviewAssignment, ...], Field(min_length=5, max_length=5)]


class PacketOriginal(FrozenStrictModel):
    payload_base64: Annotated[str, Field(min_length=1, max_length=5_464)]
    signature_base64: Annotated[str, Field(min_length=1, max_length=10_924)]

    def decode(self) -> SignedOriginal:
        return SignedOriginal(
            decode_base64(self.payload_base64), decode_base64(self.signature_base64)
        )


class SignaturePacket(FrozenStrictModel):
    plan: PacketOriginal
    closures: Annotated[tuple[PacketOriginal, ...], Field(min_length=5, max_length=5)]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def decode_base64(value: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError as error:
        raise ValueError("invalid base64 original") from error
    require(base64.b64encode(raw).decode("ascii") == value, "noncanonical base64 original")
    return raw


def file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def read_bounded(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit, "release evidence input is outside its byte bound")
    return raw


def frame(domain: str, payload: dict[str, object]) -> bytes:
    return canonical_bytes({"domain": domain, "payload": payload})


def entry_subject(pins: ReleasePins) -> dict[str, object]:
    return {
        "contract_id": "release-entry-source-projection/v1",
        "bound_release_plan_digest": pins.release_plan_sha256,
        "sprint": "S4",
        "release": VERSION,
        "package_version": VERSION,
        "source_commit": pins.source_commit,
        "source_tree_digest": pins.source_tree_sha256,
        "release_entry_ticket_ids": [*TICKETS, PUBLICATION_TICKET],
        "publication_ticket_id": PUBLICATION_TICKET,
        "source_ticket_ids": list(TICKETS),
    }


def signed_payloads(pins: ReleasePins, enrollment_sha256: str) -> tuple[bytes, ...]:
    """Return the six exact signature inputs in the selected order."""
    plan = frame(
        PLAN_DOMAIN,
        {
            "contract_id": "preview-release-entry-binding/v1",
            "sprint": "S4",
            "release": VERSION,
            "package_version": VERSION,
            "bound_release_plan_digest": pins.release_plan_sha256,
            "bound_release_entry_digest": pins.release_entry_sha256,
            "source_ticket_ids": list(TICKETS),
            "release_plan_authority_trust_snapshot_digest": enrollment_sha256,
        },
    )
    receipts = tuple(
        frame(
            RECEIPT_DOMAIN,
            {
                "contract_id": "source-ticket-completion/v1",
                "ticket_id": ticket,
                "completion_status": "accepted",
                "source_commit": pins.source_commit,
                "source_tree_digest": pins.source_tree_sha256,
            },
        )
        for ticket in TICKETS
    )
    return plan, *receipts


def check_projections(release_train: bytes, source_manifest: bytes, pins: ReleasePins) -> None:
    require(
        policy.digest(release_train) == pins.release_plan_sha256,
        "release plan differs from the selected original",
    )
    train = json_object(release_train, max_bytes=MAX_PROJECTION, label="release plan")
    require(canonical_bytes(train) == release_train, "release plan original is noncanonical")
    entries = train.get("entries")
    if not isinstance(entries, list):
        raise ValueError("invalid release-plan entries")
    selected = [
        row
        for row in entries
        if isinstance(row, dict) and row.get("sprint") == "S4" and row.get("release") == VERSION
    ]
    require(len(selected) == 1, "release plan has an ambiguous S4 entry")
    row = selected[0]
    preview = row.get("preview_publication")
    require(
        policy.digest(canonical_bytes(row)) == pins.release_row_sha256
        and row.get("package_version") == VERSION
        and row.get("ticket_ids") == [*TICKETS, PUBLICATION_TICKET]
        and isinstance(preview, dict)
        and preview.get("source_ticket_ids") == list(TICKETS)
        and preview.get("publication_ticket_id") == PUBLICATION_TICKET,
        "S4 row or ordered ticket scope differs",
    )
    require(
        policy.digest(source_manifest) == pins.source_manifest_sha256
        and policy.digest(MANIFEST_FRAME + source_manifest) == pins.source_tree_sha256,
        "source tree projection differs from the selected original",
    )
    manifest = json_object(source_manifest, max_bytes=MAX_PROJECTION, label="source tree manifest")
    require(
        canonical_bytes(manifest) == source_manifest
        and set(manifest) == {"entries", "format"}
        and manifest["format"] == "agent-assure-preview-source-tree-manifest/1"
        and isinstance(manifest["entries"], list),
        "source tree manifest original or format differs",
    )
    require(
        policy.digest(frame("agent-assure/release-entry-source-projection/v1", entry_subject(pins)))
        == pins.release_entry_sha256,
        "release entry projection differs",
    )


def check_key(signer: Signer) -> None:
    fields = signer.public_key.split(" ")
    require(len(fields) == 2 and fields[0] == "ssh-ed25519", "expected one Ed25519 public key")
    blob = decode_base64(fields[1])
    require(
        blob.startswith(ED25519_HEADER) and len(blob) == len(ED25519_HEADER) + 32,
        "invalid OpenSSH Ed25519 public key",
    )
    fingerprint = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    require("SHA256:" + fingerprint == signer.fingerprint, "enrolled key fingerprint differs")


def read_enrollment(observation: AuthorityObservation, pins: ReleasePins) -> Enrollment:
    fields = json_object(observation.original, max_bytes=MAX_ENROLLMENT, label="enrollment")
    enrollment = Enrollment.model_validate_json(canonical_bytes(fields))
    require(
        (
            enrollment.source_commit,
            enrollment.source_git_tree,
            enrollment.source_tree_sha256,
            enrollment.release_plan_sha256,
            enrollment.release_entry_sha256,
        )
        == (
            pins.source_commit,
            pins.source_git_tree,
            pins.source_tree_sha256,
            pins.release_plan_sha256,
            pins.release_entry_sha256,
        ),
        "enrollment selects another release source or projection",
    )
    plan = enrollment.release_plan_signer
    reviewer = enrollment.source_reviewer
    require(
        (plan.principal, plan.role, reviewer.principal, reviewer.role)
        == ("acblabs", "release_plan_authority", REVIEWER, "independent_source_review")
        and plan.fingerprint != reviewer.fingerprint,
        "signer roles, principals or keys lack the required separation",
    )
    check_key(plan)
    check_key(reviewer)
    require(
        tuple(row.ticket_id for row in enrollment.source_review) == TICKETS,
        "review assignments differ from the ordered source ticket scope",
    )
    for assignment in enrollment.source_review:
        producers = (*assignment.authors, *assignment.evidence_producers)
        require(
            reviewer.principal.casefold() not in {person.casefold() for person in producers},
            f"reviewer is an author or evidence producer for {assignment.ticket_id}",
        )
    return enrollment


def check_time(observation: AuthorityObservation, moment: datetime) -> None:
    merged = observation.merged_at
    require(
        merged.utcoffset() is not None and moment.utcoffset() is not None,
        "authority requires timezone-aware observation and merge times",
    )
    merged_utc = merged.astimezone(UTC)
    require(
        merged_utc <= moment.astimezone(UTC) < merged_utc + timedelta(days=30),
        "release authority is outside its effective validity interval",
    )


def verify_original(
    executable: Path,
    original: SignedOriginal,
    expected: bytes,
    signer: Signer,
    namespace: str,
    scratch: Path,
) -> None:
    require(
        len(original.payload) <= MAX_PAYLOAD and original.payload == expected,
        "signed payload differs from the exact expected canonical bytes",
    )
    require(
        0 < len(original.signature) <= MAX_SIGNATURE
        and Armor.fullmatch(original.signature) is not None,
        "invalid detached OpenSSH signature original",
    )
    allows = scratch / "allowed-signers"
    signature = scratch / "original.sig"
    allows.write_bytes(
        f'{signer.principal} namespaces="{namespace}" {signer.public_key}\n'.encode("ascii")
    )
    signature.write_bytes(original.signature)
    result = subprocess.run(
        [
            str(executable),
            "-Y",
            "verify",
            "-f",
            str(allows),
            "-I",
            signer.principal,
            "-n",
            namespace,
            "-s",
            str(signature),
        ],
        input=original.payload,
        capture_output=True,
        check=False,
        timeout=15,
    )
    require(result.returncode == 0, f"detached signature verification failed for {namespace}")


def utc_now() -> datetime:
    return datetime.now(UTC)


def verify_release_authority(
    inputs: ReleaseInputs,
    observe: Callable[[], AuthorityObservation],
    ssh_keygen: Path,
    *,
    clock: Callable[[], datetime] = utc_now,
    pins: ReleasePins = PINNED,
) -> dict[str, object]:
    """Verify originals under a caller-authenticated current authority reader."""
    check_projections(inputs.release_train, inputs.source_manifest, pins)
    observation = observe()
    opened_at = clock()
    check_time(observation, opened_at)
    enrollment = read_enrollment(observation, pins)
    executable = ssh_keygen.resolve(strict=True)
    require(
        file_sha256(executable) == enrollment.native_ssh_keygen_sha256
        and file_sha256(Path(__file__)) == enrollment.verifier_sha256,
        "verifier or native OpenSSH executable differs from the selected profile",
    )
    enrollment_sha256 = policy.digest(observation.original)
    plan, *receipts = signed_payloads(pins, enrollment_sha256)
    require(len(inputs.closures) == len(TICKETS), "expected exactly five source receipts")
    with TemporaryDirectory(prefix="aa-s4-") as temporary:
        scratch = Path(temporary)
        verify_original(
            executable, inputs.plan, plan, enrollment.release_plan_signer, PLAN_NAMESPACE, scratch
        )
        for original, expected in zip(inputs.closures, receipts, strict=True):
            verify_original(
                executable,
                original,
                expected,
                enrollment.source_reviewer,
                RECEIPT_NAMESPACE,
                scratch,
            )
    fresh = observe()
    verified_at = clock()
    check_time(fresh, verified_at)
    require(verified_at >= opened_at, "trusted observation time moved backwards")
    require(fresh == observation, "protected release authority changed during verification")
    require(
        file_sha256(executable) == enrollment.native_ssh_keygen_sha256
        and file_sha256(Path(__file__)) == enrollment.verifier_sha256,
        "verifier or native OpenSSH executable changed during verification",
    )

    rows = [
        {"ticket_id": ticket, "receipt_digest": policy.digest(original.payload)}
        for ticket, original in zip(TICKETS, inputs.closures, strict=True)
    ]
    require(
        len({row["receipt_digest"] for row in rows}) == len(TICKETS),
        "duplicate source receipt digest",
    )
    return {
        "format": "agent-assure-s4-verified-source-closures/1",
        "authorization_effect": "none",
        "package_version": VERSION,
        "source_commit": pins.source_commit,
        "source_git_tree": pins.source_git_tree,
        "source_tree_sha256": pins.source_tree_sha256,
        "release_plan_sha256": pins.release_plan_sha256,
        "release_entry_sha256": pins.release_entry_sha256,
        "ordered_release_ticket_ids": [*TICKETS, PUBLICATION_TICKET],
        "protected_head": observation.protected_head,
        "enrollment_commit": observation.enrollment_commit,
        "enrollment_pr": observation.enrollment_pr,
        "enrollment_sha256": enrollment_sha256,
        "verified_at_utc": verified_at.astimezone(UTC).isoformat(),
        "plan_payload_sha256": policy.digest(inputs.plan.payload),
        "plan_signature_sha256": policy.digest(inputs.plan.signature),
        "release_plan_principal": enrollment.release_plan_signer.principal,
        "release_plan_key_id": enrollment.release_plan_signer.fingerprint,
        "receipt_reviewer_principal": enrollment.source_reviewer.principal,
        "receipt_reviewer_key_id": enrollment.source_reviewer.fingerprint,
        "source_receipts": [
            {**row, "signature_sha256": policy.digest(original.signature)}
            for row, original in zip(rows, inputs.closures, strict=True)
        ],
        "external_closure_sha256": policy.digest(
            frame(
                CLOSURE_DOMAIN,
                {"source_ticket_ids": list(TICKETS), "completion_receipt_rows": rows},
            )
        ),
        "runtime_closure_sha256": policy.digest(RUNTIME_CLOSURE_FRAME + canonical_bytes(rows)),
    }


def github(path: str) -> bytes:
    return subprocess.check_output(
        ["gh", "api", "--hostname", "github.com", "--method", "GET", path],
        stdin=subprocess.DEVNULL,
        timeout=30,
    )


def read_live_authority(repo: Path, api: Callable[[str], bytes] = github) -> AuthorityObservation:
    """Authenticate the enrollment's own protected introducing merge."""
    head = (
        policy.git(repo, "rev-parse", "--verify", policy.PROTECTED_REF + "^{commit}")
        .decode()
        .strip()
    )
    owner.verify_hosted_owner_access(repo, head, api)
    repository = json_object(api(f"repos/{REPOSITORY}"), label="repository observation")
    require(repository.get("node_id") == REPOSITORY_NODE, "protected repository identity differs")
    policy.git(repo, "merge-base", "--is-ancestor", PINNED.source_commit, head)
    tree = policy.git(repo, "rev-parse", f"{PINNED.source_commit}^{{tree}}").decode().strip()
    require(tree == PINNED.source_git_tree, "protected release Git tree differs")
    original = policy.committed(repo, head, ENROLLMENT_PATH)
    introducing = (
        policy.git(repo, "rev-list", "-1", "--first-parent", head, "--", ENROLLMENT_PATH)
        .decode()
        .strip()
    )
    require(
        bool(introducing) and policy.committed(repo, introducing, ENROLLMENT_PATH) == original,
        "effective enrollment lacks its introducing protected change",
    )
    related = json.loads(api(f"repos/{REPOSITORY}/commits/{introducing}/pulls?per_page=100"))
    candidates = [
        row["number"]
        for row in related
        if row.get("merge_commit_sha") == introducing
        and row.get("merged_at")
        and type(row.get("number")) is int
        and row["number"] > 0
    ]
    require(len(candidates) == 1, "enrollment lacks one exact introducing pull request")
    number = candidates[0]
    pull = json_object(api(f"repos/{REPOSITORY}/pulls/{number}"), label="enrollment pull request")
    require(
        pull["number"] == number
        and pull["merged"] is True
        and pull["merge_commit_sha"] == introducing
        and pull["merged_by"]["login"] == "acblabs"
        and pull["base"]["ref"] == "main"
        and pull["base"]["repo"]["node_id"] == REPOSITORY_NODE,
        "enrollment was not introduced by the protected owner merge",
    )
    observation = AuthorityObservation(
        protected_head=head,
        enrollment_commit=introducing,
        enrollment_pr=number,
        merged_at=datetime.fromisoformat(pull["merged_at"]),
        original=original,
    )
    enrollment = read_enrollment(observation, PINNED)
    require(
        policy.digest(policy.committed(repo, head, VERIFIER_PATH)) == enrollment.verifier_sha256
        and policy.digest(policy.committed(repo, head, "requirements.lock"))
        == enrollment.requirements_lock_sha256,
        "current protected verifier or dependency lock differs from the enrollment",
    )
    owner.verify_hosted_owner_access(repo, head, api)
    return observation


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "release-train", "source-manifest", "signature-packet", "ssh-keygen"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        raw = read_bounded(args.signature_packet, 131_072)
        packet = SignaturePacket.model_validate_json(
            canonical_bytes(json_object(raw, max_bytes=131_072, label="original signature packet"))
        )
        inputs = ReleaseInputs(
            read_bounded(args.release_train, MAX_PROJECTION),
            read_bounded(args.source_manifest, MAX_PROJECTION),
            packet.plan.decode(),
            tuple(closure.decode() for closure in packet.closures),
        )
        result = verify_release_authority(
            inputs, lambda: read_live_authority(args.repo), args.ssh_keygen
        )
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Sprint 4 release authority held: {error}\n")
    print(canonical_bytes(result).decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
