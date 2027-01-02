"""Verify exact Sprint 4 preview inventories and write completion records."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import PurePosixPath, PureWindowsPath
from types import MappingProxyType
from typing import Literal
from urllib.parse import urlsplit

from agent_assure.alpha_publication_prepare import (
    PUBLICATION_TICKET_ID,
    RELEASE_TICKET_IDS,
    PreparedAlphaPublication,
    seal_release_root,
)
from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.v1 import inspect_v1_original_content, require_v1_root_self_digest
from agent_assure.schema.v1_base import require_utc_wire_time
from agent_assure.schema.v1_digest_graph import V1DigestGraph, V1DigestResolver
from agent_assure.schema.v1_release import (
    MAX_RELEASE_ROWS,
    MAX_RELEASE_TOTAL_BYTES,
    CandidateInstallVerification,
    ChannelArtifactManifest,
    ChannelPublicationFacts,
    ChannelPublicationReceipt,
    GitHubReleaseTarget,
    PreviewDownloadedWheel,
    PreviewPublication,
    PyPIReleaseTarget,
    ReleaseArtifactFile,
    ReleaseArtifactInventory,
    ReleaseAuthorityReference,
    ReleaseCandidateReference,
    ReleaseExternalReference,
    ReleaseFileKind,
    ReleaseVerifierCapability,
    ReleaseVerifierExecutionSubject,
    RemoteArtifactReadback,
    release_inventory_digest,
)

PublicTarget = GitHubReleaseTarget | PyPIReleaseTarget
ChannelOutcome = Literal["complete", "partial", "failed", "conflict"]
WriterCapture = Callable[[str, bytes, V1DigestGraph], None]
GraphForPayload = Callable[[str, str, str, Mapping[str, object]], V1DigestGraph]
PYPI_SIMPLE = "https://pypi.org/simple"
PYPI_FILES = "https://files.pythonhosted.org"
METADATA_PROBE = (
    "import json, sys; from importlib.metadata import version; import agent_assure; "
    "print(json.dumps({'metadata_version': version('agent-assure'), "
    "'package_version': agent_assure.__version__, 'module_origin': agent_assure.__file__, "
    "'interpreter': sys.executable}))"
)


@dataclass(frozen=True)
class RemoteFile:
    path: str
    kind: ReleaseFileKind
    object_id: str
    origin: str
    content: bytes


@dataclass(frozen=True)
class ChannelObservation:
    """Observed inventory and downloaded bytes from the read-only channel adapter."""

    target: PublicTarget
    files: tuple[RemoteFile, ...]
    prerelease: bool | None
    indexes: tuple[str, ...] = ()


@dataclass(frozen=True)
class VerifierRun:
    """The verifier's authenticated occurrence and separately verified capability."""

    run_id: str
    capability_run_id: str
    execution: ReleaseVerifierExecutionSubject
    capability: ReleaseVerifierCapability
    expected_capability_digest: str
    verifier_policy_digest: str
    capability_issuer: ReleaseAuthorityReference
    capability_reference: ReleaseExternalReference
    signer: ReleaseAuthorityReference
    clock_proof: ReleaseExternalReference
    started_at_utc: str
    completed_at_utc: str


@dataclass(frozen=True)
class InstallObservation:
    """Exact execution output and independently authenticated commitment."""

    record_bytes: bytes
    expected_record_sha256: str
    expected_projection_digest: str
    wheel_bytes: bytes
    direct_url_bytes: bytes
    installed_record_bytes: bytes
    metadata_stdout: bytes
    cli_stdout: bytes


@dataclass(frozen=True)
class VerifiedSignature:
    signer: ReleaseAuthorityReference
    contract_id: str
    original_sha256: str
    projection_digest: str


@dataclass(frozen=True)
class VerifierInputs:
    run: VerifierRun
    github_discovery_policy_digest: str
    github_delivery_origins: frozenset[str]
    read_channel: Callable[[PublicTarget], ChannelObservation]
    read_install: Callable[[RemoteFile], InstallObservation]
    graph_for: Callable[[str, str, str], V1DigestGraph]
    graph_resolver: V1DigestResolver
    verify_signature: Callable[[str, bytes], VerifiedSignature]
    graph_for_payload: GraphForPayload | None = None


@dataclass(frozen=True)
class PublicationReadback:
    github: ChannelPublicationFacts
    pypi: ChannelPublicationFacts
    install: CandidateInstallVerification | None = None
    completion: PreviewPublication | None = None


def write_install_proof(model: CandidateInstallVerification) -> bytes:
    """Write the canonical original of a verified clean install."""
    return _write_root(model)


def write_channel_receipt(model: ChannelPublicationReceipt) -> bytes:
    """Write the canonical original for channel receipt signing."""
    return _write_root(model)


def write_preview_completion(model: PreviewPublication) -> bytes:
    """Write the canonical original for preview completion signing."""
    return _write_root(model)


def _write_root(
    model: CandidateInstallVerification | ChannelPublicationReceipt | PreviewPublication,
) -> bytes:
    payload = model.model_dump(mode="json", by_alias=True)
    require_v1_root_self_digest(model.contract_id, payload)
    return canonical_bytes(payload)


def _sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _time(wire: str) -> datetime:
    return datetime.fromisoformat(require_utc_wire_time(wire))


def _check_manifest(manifest: ChannelArtifactManifest, inputs: VerifierInputs) -> None:
    require_v1_root_self_digest(manifest.contract_id, manifest.model_dump(mode="json"))
    manifest.digest_graph.require_resolved(inputs.graph_resolver)


def readback_clock_subject_digest(run_id: str, started_at: str, completed_at: str) -> str:
    subject = {"run_id": run_id, "started_at_utc": started_at, "completed_at_utc": completed_at}
    return _sha256(b"agent-assure:alpha-readback-clock/v1\x00" + canonical_bytes(subject))


def _check_run(
    prepared: PreparedAlphaPublication, github_target: GitHubReleaseTarget, run: VerifierRun
) -> None:
    capability = ReleaseVerifierCapability.model_validate(run.capability.model_dump())
    if run.signer.person_id == prepared.publisher_person_id:
        raise ValueError("publisher and verifier must be distinct")
    if (
        capability.capability_receipt_digest != run.expected_capability_digest
        or run.capability_reference.reference_digest != run.expected_capability_digest
        or run.capability_reference.role != "verifier_capability"
        or run.capability_reference.authority != run.capability_issuer
        or capability.authorized_signer != run.signer
    ):
        raise ValueError("verifier capability receipt or signer differs")
    if (
        not run.run_id
        or run.capability_run_id != run.run_id
        or capability.execution_subject != run.execution
        or run.execution.repository_node_id != github_target.repository_node_id
        or run.execution.policy_trust_snapshot_digest != run.signer.trust_snapshot_digest
        or run.verifier_policy_digest != prepared.github.verifier_policy_digest
        or prepared.pypi.verifier_policy_digest != prepared.github.verifier_policy_digest
        or not {"github_releases_read", "pypi_read", "receipt_signing"}
        <= set(capability.read_capabilities)
    ):
        raise ValueError("verifier capability does not cover the exact execution")
    if (
        run.clock_proof.role != "clock_provenance"
        or run.clock_proof.subject_digest
        != readback_clock_subject_digest(run.run_id, run.started_at_utc, run.completed_at_utc)
    ):
        raise ValueError("trusted clock proof differs")
    start, end = _time(run.started_at_utc), _time(run.completed_at_utc)
    valid = capability.validity
    approval = prepared.publisher_validity
    if not (
        _time(valid.issued_at_utc) <= start <= end < _time(valid.expires_at_utc)
        and _time(approval.issued_at_utc) <= start <= end < _time(approval.expires_at_utc)
        and all(
            _time(manifest.manifest_created_at_utc) <= start
            for manifest in (prepared.github, prepared.pypi)
        )
    ):
        raise ValueError("capability, approval or manifest time does not cover readback")


def _observe(
    manifest: ChannelArtifactManifest,
    observation: ChannelObservation,
    prepared: PreparedAlphaPublication,
    inputs: VerifierInputs,
) -> ChannelPublicationFacts:
    run = inputs.run
    target = manifest.target
    if observation.target != target:
        raise ValueError("readback target differs from the approved target")
    if target.channel == "github" and observation.prerelease is not True:
        raise ValueError("GitHub readback must identify a prerelease")
    if target.channel == "pypi" and observation.indexes != (PYPI_SIMPLE,):
        raise ValueError("readback requires the production PyPI index alone")
    if len(observation.files) > MAX_RELEASE_ROWS or any(
        type(file.content) is not bytes for file in observation.files
    ):
        raise ValueError("readback requires a bounded count of actual artifact bytes")
    if sum(len(file.content) for file in observation.files) > MAX_RELEASE_TOTAL_BYTES:
        raise ValueError("readback artifact bytes exceed the aggregate bound")

    origins = inputs.github_delivery_origins if target.channel == "github" else {PYPI_FILES}
    if any(file.origin not in origins for file in observation.files):
        raise ValueError("distribution download did not resolve to an approved production origin")

    files = sorted(observation.files, key=lambda file: file.path.encode("utf-8"))
    entries = tuple(
        ReleaseArtifactFile(
            path=file.path, kind=file.kind, size=len(file.content), sha256=_sha256(file.content)
        )
        for file in files
    )
    inventory = ReleaseArtifactInventory(
        entries=entries, count=len(entries), set_digest=release_inventory_digest(entries)
    )
    expected = {row.path: row for row in manifest.expected_inventory.entries}
    observed = {row.path: row for row in entries}
    if len({file.object_id for file in files}) != len(files):
        raise ValueError("readback repeats an immutable remote object identity")
    object_bindings = tuple(
        RemoteArtifactReadback(
            path=row.path,
            immutable_remote_object_id=file.object_id,
            readback_evidence_digest=_sha256(
                canonical_bytes(
                    {
                        "target": target.model_dump(mode="json"),
                        "object_id": file.object_id,
                        "origin": file.origin,
                        "file": row.model_dump(mode="json"),
                    }
                )
            ),
        )
        for row, file in zip(entries, files, strict=True)
    )
    outcome, reason = _classify(expected, observed)
    terminal = {
        ("github", "complete"): "PUBLISHED_COMPLETE",
        ("pypi", "complete"): "COMPLETE_VISIBLE_VERIFIED",
    }
    status = terminal.get((target.channel, outcome))
    if status is None:
        status = {"partial": "PENDING", "failed": "FAILED", "conflict": "CONFLICT"}[outcome]
    return ChannelPublicationFacts.model_validate(
        {
            "candidate": prepared.candidate,
            "target": target,
            "target_manifest_digest": manifest.self_digest,
            "target_manifest_created_at_utc": manifest.manifest_created_at_utc,
            "expected_inventory": manifest.expected_inventory,
            "observed_inventory": inventory,
            "inventory_equal": outcome == "complete",
            "remote_objects": object_bindings,
            "publisher_person_id": prepared.publisher_person_id,
            "verifier": run.signer,
            "verifier_capability": run.capability,
            "readback_started_at_utc": run.started_at_utc,
            "readback_completed_at_utc": run.completed_at_utc,
            "trusted_clock_proof": run.clock_proof,
            "terminal_state": status,
            "outcome": outcome,
            "reasons": (reason,) if reason else (),
        }
    )


def _classify(
    expected: dict[str, ReleaseArtifactFile], observed: dict[str, ReleaseArtifactFile]
) -> tuple[ChannelOutcome, str | None]:
    common = expected.keys() & observed.keys()
    if any(expected[path].sha256 != observed[path].sha256 for path in common):
        return "conflict", "IMMUTABLE_ARTIFACT_CONFLICT"
    if observed.keys() - expected.keys() or any(
        expected[path] != observed[path] for path in common
    ):
        return "failed", "REMOTE_INVENTORY_MISMATCH"
    if expected.keys() - observed.keys():
        return "partial", "REMOTE_INVENTORY_PARTIAL"
    return "complete", None


def _install(
    prepared: PreparedAlphaPublication,
    inputs: VerifierInputs,
    downloaded: RemoteFile,
    wheel: ReleaseArtifactFile,
    *,
    require_canonical: bool,
) -> tuple[CandidateInstallVerification, bytes]:
    evidence = inputs.read_install(downloaded)
    measured = inspect_v1_original_content(
        evidence.record_bytes,
        expected_contract_id="candidate-install-verification/v1",
        expected_original_sha256=evidence.expected_record_sha256,
        expected_projection_digest=evidence.expected_projection_digest,
    )
    install = CandidateInstallVerification.model_validate_json(measured.canonical_original_bytes)
    install.digest_graph.require_resolved(inputs.graph_resolver)
    run = inputs.run
    if (
        install.candidate != prepared.candidate
        or install.scope_digest != prepared.pypi.scope_digest
        or install.verifier != run.signer
        or install.verifier_capability != run.capability_reference
        or install.outcome != "verified"
        or not install.candidate_integrity_acceptance
        or not (
            _time(run.started_at_utc)
            <= _time(install.commands[0].started_at_utc)
            <= _time(install.commands[-1].completed_at_utc)
            <= _time(run.completed_at_utc)
        )
    ):
        raise ValueError("clean install does not cover the exact verifier and candidate")
    if (
        install.dependency_lock_digest != prepared.dependency_lock_digest
        or install.platform_wheelhouse_digest != prepared.platform_wheelhouse_digest
        or "--only-binary=:all:" not in install.commands[1].argv
    ):
        raise ValueError("clean install does not use the approved locked binary-only wheelhouse")

    path_type = PureWindowsPath if install.environment.path_flavour == "windows" else PurePosixPath
    staged_wheel = path_type(install.install_source_wheel_path)
    if (
        staged_wheel.name != downloaded.path
        or install.install_source_wheel_sha256 != wheel.sha256
        or _sha256(evidence.wheel_bytes) != wheel.sha256
        or _sha256(evidence.installed_record_bytes) != install.installed_record_digest
    ):
        raise ValueError("clean install bytes or installed RECORD differ")
    bare_hash = wheel.sha256.removeprefix("sha256:")
    provenance = {"url": staged_wheel.as_uri(), "archive_info": {"hashes": {"sha256": bare_hash}}}
    archive_info = {"hashes": {"sha256": bare_hash}, "hash": "sha256=" + bare_hash}
    if type(evidence.direct_url_bytes) is not bytes or len(evidence.direct_url_bytes) > 16_384:
        raise ValueError("direct URL evidence is not a bounded actual document")
    observed_url = json.loads(evidence.direct_url_bytes, object_pairs_hook=_unique_keys)
    if (
        observed_url not in (provenance, {**provenance, "archive_info": archive_info})
        or _sha256(evidence.direct_url_bytes) != install.direct_url_evidence_digest
    ):
        raise ValueError("direct URL evidence differs from the verifier-owned exact wheel")
    _check_install_probes(install, evidence)
    original = write_install_proof(install)
    if require_canonical and original != evidence.record_bytes:
        raise ValueError("clean install proof differs from the authenticated canonical original")
    return install, original


def _check_install_probes(
    install: CandidateInstallVerification, evidence: InstallObservation
) -> None:
    metadata_probe, cli_probe = install.commands[-2:]
    environment = install.environment
    if metadata_probe.argv != (environment.interpreter_path, "-I", "-c", METADATA_PROBE):
        raise ValueError("clean install metadata command lacks the exact isolated origin probe")
    if cli_probe.argv != (environment.console_script_path, "--version"):
        raise ValueError("clean install console command is not the exact version probe")
    if (
        not 0 < len(evidence.metadata_stdout) <= 16_384
        or _sha256(evidence.metadata_stdout) != metadata_probe.stdout_digest
        or evidence.cli_stdout.rstrip(b"\r\n") != install.cli_version.encode("ascii")
        or _sha256(evidence.cli_stdout) != cli_probe.stdout_digest
    ):
        raise ValueError("clean install probe output differs from the authenticated evidence")
    expected = {
        "metadata_version": install.installed_metadata_version,
        "package_version": install.installed_metadata_version,
        "module_origin": environment.imported_module_path,
        "interpreter": environment.interpreter_path,
    }
    if json.loads(evidence.metadata_stdout, object_pairs_hook=_unique_keys) != expected:
        raise ValueError("installed package version or module origin differs")


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("installation evidence repeats a JSON key")
    return result


def _signed_root(
    root: ChannelPublicationReceipt | PreviewPublication,
    original: bytes,
    inputs: VerifierInputs,
) -> None:
    root.digest_graph.require_resolved(inputs.graph_resolver)
    expected = VerifiedSignature(
        inputs.run.signer, root.contract_id, _sha256(original), root.self_digest
    )
    if inputs.verify_signature(root.contract_id, original) != expected:
        raise ValueError("signed receipt does not cover the exact root and authorized signer")


def _receipt(
    manifest: ChannelArtifactManifest, facts: ChannelPublicationFacts, inputs: VerifierInputs
) -> ChannelPublicationReceipt:
    contract = "channel-publication-receipt/v1"
    instance = f"{manifest.instance_id}.receipt"
    payload: dict[str, object] = {
        "contract_id": contract,
        "artifact_kind": "channel-publication-receipt",
        "schema_version": manifest.schema_version,
        "instance_id": instance,
        "scope_digest": manifest.scope_digest,
        "publication": facts,
        "signer": inputs.run.signer,
    }
    payload["digest_graph"] = _graph_for_root(
        inputs, contract, instance, manifest.scope_digest, payload
    )
    return seal_release_root(ChannelPublicationReceipt, payload)


def _graph_for_root(
    inputs: VerifierInputs,
    contract_id: str,
    instance_id: str,
    scope_digest: str,
    payload: Mapping[str, object],
) -> V1DigestGraph:
    if inputs.graph_for_payload is None:
        return inputs.graph_for(contract_id, instance_id, scope_digest)
    return inputs.graph_for_payload(
        contract_id, instance_id, scope_digest, MappingProxyType(dict(payload))
    )


def _https_origin(origin: str) -> bool:
    parsed = urlsplit(origin)
    return parsed.hostname is not None and origin == f"https://{parsed.hostname}"


def verify_publication(
    prepared: PreparedAlphaPublication,
    inputs: VerifierInputs,
    *,
    require_canonical_install: bool = False,
    capture_writer: WriterCapture | None = None,
) -> PublicationReadback:
    """Verify exact public readback through independently authenticated adapters.

    The capture receives the actual originals and resolved graphs after every
    required receipt signature has verified.
    """
    github_target = prepared.github.target
    pypi_target = prepared.pypi.target
    if not isinstance(github_target, GitHubReleaseTarget) or not isinstance(
        pypi_target, PyPIReleaseTarget
    ):
        raise ValueError("preview requires exact GitHub and production PyPI targets")
    if (
        inputs.github_discovery_policy_digest != github_target.discovery_policy_digest
        or not inputs.github_delivery_origins
        or any(not _https_origin(origin) for origin in inputs.github_delivery_origins)
    ):
        raise ValueError("GitHub delivery origins differ from the independently selected policy")
    _check_run(prepared, github_target, inputs.run)
    for manifest in (prepared.github, prepared.pypi):
        _check_manifest(manifest, inputs)
        if manifest.candidate != prepared.candidate:
            raise ValueError("preview manifest differs from the prepared candidate or channel")

    github_observation = inputs.read_channel(github_target)
    github = _observe(prepared.github, github_observation, prepared, inputs)
    pypi_observation = inputs.read_channel(pypi_target)
    pypi = _observe(prepared.pypi, pypi_observation, prepared, inputs)
    if github.outcome != "complete" or pypi.outcome != "complete":
        return PublicationReadback(github, pypi)

    shared = []
    for facts in (github, pypi):
        shared.append(
            {
                entry.kind: (entry.size, entry.sha256)
                for entry in facts.observed_inventory.entries
                if entry.kind in {"wheel", "sdist"}
            }
        )
    if shared[0] != shared[1]:
        raise ValueError("observed common wheel and sdist differ across channels")

    wheel = next(entry for entry in pypi.observed_inventory.entries if entry.kind == "wheel")
    downloaded = next(file for file in pypi_observation.files if file.path == wheel.path)
    install, install_original = _install(
        prepared, inputs, downloaded, wheel, require_canonical=require_canonical_install
    )
    github_receipt = _receipt(prepared.github, github, inputs)
    pypi_receipt = _receipt(prepared.pypi, pypi, inputs)
    contract = "preview-publication/v1"
    instance = f"{prepared.candidate.subject.candidate_id}.preview"
    scope = prepared.pypi.scope_digest
    payload: dict[str, object] = {
        "contract_id": contract,
        "artifact_kind": "preview-publication",
        "schema_version": prepared.pypi.schema_version,
        "instance_id": instance,
        "scope_digest": scope,
        "candidate": prepared.candidate,
        "version_selection": prepared.version_selection,
        "release_plan": prepared.release_plan,
        "release_entry": prepared.release_entry,
        "ordered_release_ticket_ids": RELEASE_TICKET_IDS,
        "final_publication_ticket_id": PUBLICATION_TICKET_ID,
        "source_ticket_closure": prepared.source_ticket_closure,
        "source_ticket_closure_digest": prepared.source_ticket_closure_digest,
        "github": github_receipt,
        "pypi": pypi_receipt,
        "publisher_authorization": prepared.publisher_authorization,
        "policies": prepared.policies,
        "downloaded_wheel": PreviewDownloadedWheel(
            normalized_index_origin=pypi_target.normalized_index_origin,
            project=pypi_target.project,
            exact_version=pypi_target.exact_version,
            filename=wheel.path,
            archive_sha256=wheel.sha256,
            download_origin=downloaded.origin,
            download_evidence_digest=next(
                item.readback_evidence_digest
                for item in pypi.remote_objects
                if item.path == wheel.path
            ),
        ),
        "install_verification": ReleaseCandidateReference(
            contract_id="candidate-install-verification/v1",
            instance_id=install.instance_id,
            digest=install.self_digest,
            scope_digest=install.scope_digest,
            candidate=prepared.candidate,
        ),
        "installed_metadata_version": install.installed_metadata_version,
        "installed_record_digest": install.installed_record_digest,
        "verifier": inputs.run.signer,
        "authorization_effect": "none",
        "assurance_profile_activated": False,
    }
    payload["digest_graph"] = _graph_for_root(inputs, contract, instance, scope, payload)
    completion = seal_release_root(PreviewPublication, payload)
    signed_roots = (
        (github_receipt, write_channel_receipt(github_receipt)),
        (pypi_receipt, write_channel_receipt(pypi_receipt)),
        (completion, write_preview_completion(completion)),
    )
    for root, original in signed_roots:
        _signed_root(root, original, inputs)
    if capture_writer is not None:
        capture_writer(install.contract_id, install_original, install.digest_graph)
        for root, original in signed_roots:
            capture_writer(root.contract_id, original, root.digest_graph)
    return PublicationReadback(github, pypi, install, completion)
