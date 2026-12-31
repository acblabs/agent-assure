from __future__ import annotations

import hashlib
import json
import subprocess
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from agent_assure.alpha_publication_prepare import PreparedAlphaPublication, seal_release_root
from agent_assure.alpha_publication_verify import (
    METADATA_PROBE,
    PYPI_FILES,
    PYPI_SIMPLE,
    ChannelObservation,
    InstallObservation,
    PublicTarget,
    RemoteFile,
    VerifiedSignature,
    VerifierInputs,
    VerifierRun,
    readback_clock_subject_digest,
    verify_publication,
    write_channel_receipt,
    write_install_proof,
    write_preview_completion,
)
from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_digest_graph import V1DigestGraph, V1DigestNode, V1DigestSubject
from agent_assure.schema.v1_release import (
    CandidateInstallVerification,
    ChannelArtifactManifest,
    ChannelPublicationFacts,
    ChannelPublicationReceipt,
    GitHubReleaseTarget,
    ReleaseArtifactInventory,
    ReleaseAuthorityReference,
    ReleaseExternalReference,
    ReleaseVerifierCapability,
    ReleaseVerifierExecutionSubject,
    release_inventory_digest,
)
from tests.unit.release.test_s4_alpha_publication_prepare import AlphaFixture, make_alpha_fixture
from tests.unit.schema.test_v1_digest_projections import (
    _release_authority,
    _release_external,
    _release_install_verification,
    _release_schema_graph,
)

ROOT = Path(__file__).resolve().parents[3]
RECORD = b"agent_assure/__init__.py,sha256=fixture,10\n"


def _sha(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _time_after(value: str, minutes: int) -> str:
    return (
        (datetime.fromisoformat(value) + timedelta(minutes=minutes))
        .isoformat()
        .replace("+00:00", "Z")
    )


def _graph(contract: str, instance: str, scope: str) -> V1DigestGraph:
    raw = _release_schema_graph(contract)
    raw["subject"].update(instance_id=instance, scope_digest=scope)
    schema = ROOT / "schemas" / "v1.0.0rc1" / (contract.removesuffix("/v1") + ".schema.json")
    # The helper supplies the graph shape. The fixture binds checked-in schema bytes.
    raw["nodes"][0]["reference"]["digest"] = _sha(schema.read_bytes())
    return V1DigestGraph.model_validate(raw)


class _FixtureGraphResolver:
    def __init__(self, prepared: PreparedAlphaPublication):
        self.manifests = {
            manifest.instance_id: manifest.digest_graph
            for manifest in (prepared.github, prepared.pypi)
        }
        self.allowed_nodes = {
            node.reference.instance_id: node
            for graph in self.manifests.values()
            for node in graph.nodes
        }

    def verify_subject(self, subject: V1DigestSubject) -> None:
        expected = self.manifests.get(subject.instance_id)
        if expected is None:
            expected = _graph(subject.contract_id, subject.instance_id, subject.scope_digest)
        assert expected.subject == subject

    def verify_node(self, node: V1DigestNode) -> None:
        expected = self.allowed_nodes.get(node.reference.instance_id)
        if expected is None:
            expected = _graph(node.reference.instance_id, "unused", _sha(b"scope")).nodes[0]
        assert expected == node

    def verify_historical(self, *_args: object) -> None:
        raise AssertionError("unexpected historical dependency in the synthetic graph")


def _fixture_signature(root: Path, verifier: ReleaseAuthorityReference):
    key = root / "synthetic-preview-verifier"
    namespace = "agent-assure-alpha-preview-fixture"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        stdin=subprocess.DEVNULL,
        check=True,
        capture_output=True,
        timeout=15,
    )
    allowed = root / "allowed_signers"
    allowed.write_bytes(
        verifier.person_id.encode("ascii") + b" " + key.with_suffix(".pub").read_bytes()
    )

    def verify(contract: str, original: bytes) -> VerifiedSignature:
        path = root / (hashlib.sha256(original).hexdigest()[:16] + ".json")
        path.write_bytes(original)
        subprocess.run(
            ["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", namespace, str(path)],
            stdin=subprocess.DEVNULL,
            check=True,
            capture_output=True,
            timeout=15,
        )
        subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(allowed),
                "-I",
                verifier.person_id,
                "-n",
                namespace,
                "-s",
                str(path) + ".sig",
            ],
            input=original,
            check=True,
            capture_output=True,
            timeout=15,
        )
        return VerifiedSignature(
            verifier, contract, _sha(original), json.loads(original)["self_digest"]
        )

    return verify


def _install_observation(
    prepared: PreparedAlphaPublication,
    run: VerifierRun,
    downloaded: RemoteFile,
    *,
    binary_only: bool = True,
    wrong_scope: bool = False,
    unrelated_probe: bool = False,
    wrong_module: bool = False,
    direct_origin: str | None = None,
    graph: V1DigestGraph | None = None,
) -> InstallObservation:
    payload = _release_install_verification()
    payload["scope_digest"] = _sha(b"other scope") if wrong_scope else prepared.pypi.scope_digest
    staged_path = "/staged/" + downloaded.path
    wheel_digest = _sha(downloaded.content)
    direct_url = canonical_bytes(
        {
            "url": direct_origin or ("file://" + staged_path),
            "archive_info": {"hashes": {"sha256": wheel_digest.removeprefix("sha256:")}},
        }
    )
    version = prepared.candidate.subject.package_version
    payload.update(
        candidate=prepared.candidate,
        digest_graph=(
            graph
            if graph is not None
            else _graph(payload["contract_id"], payload["instance_id"], payload["scope_digest"])
        ),
        install_source_wheel_sha256=wheel_digest,
        install_source_wheel_path=staged_path,
        dependency_lock_digest=prepared.dependency_lock_digest,
        platform_wheelhouse_digest=prepared.platform_wheelhouse_digest,
        direct_url_evidence_digest=_sha(direct_url),
        installed_record_digest=_sha(RECORD),
        installed_metadata_version=version,
        cli_version=version,
        release_entry_version=version,
        verifier=run.signer,
        verifier_capability=run.capability_reference,
    )
    payload["commands"][2]["argv"][-1] = staged_path
    payload["environment"]["imported_module_path"] += "/__init__.py"
    interpreter = payload["environment"]["interpreter_path"]
    metadata_command = [interpreter, "-I", "-c", METADATA_PROBE]
    if unrelated_probe:
        metadata_command = [interpreter, "-I", "-c", "print('success')"]
    metadata_stdout = canonical_bytes(
        {
            "metadata_version": version,
            "package_version": version,
            "module_origin": (
                "/source/checkout/agent_assure/__init__.py"
                if wrong_module
                else payload["environment"]["imported_module_path"]
            ),
            "interpreter": interpreter,
        }
    )
    cli_stdout = version.encode("ascii") + b"\n"
    payload["commands"][4].update(argv=metadata_command, stdout_digest=_sha(metadata_stdout))
    payload["commands"][5]["stdout_digest"] = _sha(cli_stdout)
    if binary_only:
        payload["commands"][1]["argv"].insert(8, "--only-binary=:all:")
    for index, command in enumerate(payload["commands"]):
        command["started_at_utc"] = _time_after(run.started_at_utc, index)
        command["completed_at_utc"] = _time_after(run.started_at_utc, index + 1)
    record = seal_release_root(CandidateInstallVerification, payload)
    raw = canonical_bytes(record.model_dump(mode="json"))
    return InstallObservation(
        raw,
        _sha(raw),
        record.self_digest,
        downloaded.content,
        direct_url,
        RECORD,
        metadata_stdout,
        cli_stdout,
    )


def make_readback_fixture(
    data: AlphaFixture | None = None,
) -> tuple[PreparedAlphaPublication, VerifierInputs, list[str]]:
    fixture = data if data is not None else make_alpha_fixture()
    prepared, content = fixture.prepared, fixture.content
    start = max(
        prepared.github.manifest_created_at_utc,
        prepared.pypi.manifest_created_at_utc,
        prepared.publisher_validity.issued_at_utc,
    )
    signer = ReleaseAuthorityReference.model_validate(_release_authority())
    issuer = ReleaseAuthorityReference.model_validate(_release_authority("capability-issuer"))
    assert isinstance(prepared.github.target, GitHubReleaseTarget)
    execution = ReleaseVerifierExecutionSubject(
        repository_node_id=prepared.github.target.repository_node_id,
        workflow_path=".github/workflows/verify-alpha.yml",
        workflow_definition_digest=_sha(b"verifier workflow"),
        job_id="replay",
        trigger_event="workflow_dispatch",
        event_ref="refs/heads/main",
        environment_identity="preview-verification",
        verifier_principal_id="fixture-verifier",
        policy_trust_snapshot_digest=signer.trust_snapshot_digest,
    )
    capability_digest = _sha(b"verified capability")
    start_readback = _time_after(start, 1)
    end_readback = _time_after(start, 12)
    clock_subject = readback_clock_subject_digest("fixture-run-1", start_readback, end_readback)
    run = VerifierRun(
        run_id="fixture-run-1",
        capability_run_id="fixture-run-1",
        execution=execution,
        capability=ReleaseVerifierCapability.model_validate(
            {
                "capability_receipt_digest": capability_digest,
                "execution_subject": execution,
                "authorized_signer": signer,
                "validity": {"issued_at_utc": start, "expires_at_utc": _time_after(start, 90)},
                "read_capabilities": ["github_releases_read", "pypi_read", "receipt_signing"],
                "publisher_credentials_access": False,
                "publisher_environment_access": False,
                "publisher_secret_access": False,
                "publish_or_upload_capability": False,
            }
        ),
        expected_capability_digest=capability_digest,
        verifier_policy_digest=prepared.github.verifier_policy_digest,
        capability_issuer=issuer,
        capability_reference=ReleaseExternalReference.model_validate(
            {
                **_release_external("verifier_capability"),
                "reference_digest": capability_digest,
                "authority": issuer,
            }
        ),
        signer=signer,
        clock_proof=ReleaseExternalReference.model_validate(
            {**_release_external("clock_provenance"), "subject_digest": clock_subject}
        ),
        started_at_utc=start_readback,
        completed_at_utc=end_readback,
    )
    calls: list[str] = []

    def read_channel(target: PublicTarget) -> ChannelObservation:
        calls.append(target.channel)
        manifest = prepared.github if target.channel == "github" else prepared.pypi
        return ChannelObservation(
            target,
            tuple(
                RemoteFile(
                    entry.path,
                    entry.kind,
                    f"{target.channel}-{index}",
                    PYPI_FILES if target.channel == "pypi" else "https://github.com",
                    content[entry.path],
                )
                for index, entry in enumerate(manifest.expected_inventory.entries)
            ),
            True if target.channel == "github" else None,
            (PYPI_SIMPLE,) if target.channel == "pypi" else (),
        )

    def read_install(wheel: RemoteFile) -> InstallObservation:
        calls.append("install")
        return _install_observation(prepared, run, wheel)

    def unexpected_signature(*_args: object) -> VerifiedSignature:
        raise AssertionError("failed precondition reached signing")

    inputs = VerifierInputs(
        run,
        prepared.github.target.discovery_policy_digest,
        frozenset({"https://github.com"}),
        read_channel,
        read_install,
        _graph,
        _FixtureGraphResolver(prepared),
        unexpected_signature,
    )
    return prepared, inputs, calls


@pytest.fixture
def readback() -> tuple[PreparedAlphaPublication, VerifierInputs, list[str]]:
    return make_readback_fixture()


def test_readback_prepares_inert_preview_from_verified_download(readback, tmp_path: Path) -> None:
    prepared, inputs, calls = readback
    signer = _fixture_signature(tmp_path, inputs.run.signer)
    emissions: list[tuple[str, bytes, V1DigestGraph]] = []
    graph_payloads: list[Mapping[str, object]] = []

    def graph_for_payload(
        contract_id: str, instance_id: str, scope_digest: str, payload: Mapping[str, object]
    ) -> V1DigestGraph:
        graph_payloads.append(payload)
        return inputs.graph_for(contract_id, instance_id, scope_digest)

    def capture(contract_id: str, original: bytes, graph: V1DigestGraph) -> None:
        emissions.append((contract_id, original, graph))

    result = verify_publication(
        prepared,
        replace(inputs, verify_signature=signer, graph_for_payload=graph_for_payload),
        require_canonical_install=True,
        capture_writer=capture,
    )
    assert calls == ["github", "pypi", "install"]
    assert result.github.terminal_state == "PUBLISHED_COMPLETE"
    assert result.pypi.terminal_state == "COMPLETE_VISIBLE_VERIFIED"
    assert result.completion is not None and result.install is not None
    completion = result.completion
    assert completion.candidate == prepared.candidate
    assert completion.authorization_effect == "none"
    assert completion.assurance_profile_activated is False
    assert completion.install_verification.digest == result.install.self_digest
    assert completion.downloaded_wheel.archive_sha256 == result.install.install_source_wheel_sha256
    assert completion.github.publication.target_manifest_digest == prepared.github.self_digest
    assert completion.pypi.publication.target_manifest_digest == prepared.pypi.self_digest

    github_payload, pypi_payload, completion_payload = graph_payloads
    assert all(
        "digest_graph" not in payload and "self_digest" not in payload for payload in graph_payloads
    )
    assert isinstance(github_payload["publication"], ChannelPublicationFacts)
    assert isinstance(pypi_payload["publication"], ChannelPublicationFacts)
    assert isinstance(completion_payload["github"], ChannelPublicationReceipt)
    assert isinstance(completion_payload["pypi"], ChannelPublicationReceipt)
    assert github_payload["publication"] == result.github
    assert pypi_payload["publication"] == result.pypi
    assert completion_payload["github"] == completion.github
    assert completion_payload["pypi"] == completion.pypi

    install, github, pypi, preview = emissions
    assert install == (
        result.install.contract_id,
        write_install_proof(result.install),
        result.install.digest_graph,
    )
    assert github == (
        completion.github.contract_id,
        write_channel_receipt(completion.github),
        completion.github.digest_graph,
    )
    assert pypi == (
        completion.pypi.contract_id,
        write_channel_receipt(completion.pypi),
        completion.pypi.digest_graph,
    )
    assert preview == (
        completion.contract_id,
        write_preview_completion(completion),
        completion.digest_graph,
    )


@pytest.mark.parametrize(
    ("mode", "channel", "outcome", "reason"),
    [
        ("extra", "github", "failed", "REMOTE_INVENTORY_MISMATCH"),
        ("kind", "github", "failed", "REMOTE_INVENTORY_MISMATCH"),
        ("missing", "pypi", "partial", "REMOTE_INVENTORY_PARTIAL"),
        ("changed", "pypi", "conflict", "IMMUTABLE_ARTIFACT_CONFLICT"),
        ("changed_kind", "pypi", "conflict", "IMMUTABLE_ARTIFACT_CONFLICT"),
    ],
)
def test_readback_classifies_exact_inventory_differences(
    readback, mode, channel, outcome, reason
) -> None:
    prepared, inputs, calls = readback

    def read(target: PublicTarget) -> ChannelObservation:
        observed = inputs.read_channel(target)
        if target.channel != channel:
            return observed
        files = observed.files
        if mode == "extra":
            files += (replace(files[0], path="unexpected.txt", object_id="unexpected"),)
        elif mode == "missing":
            files = files[1:]
        elif mode == "kind":
            files = (replace(files[0], kind="attestation"), *files[1:])
        else:
            other_kind = "attestation" if mode == "changed_kind" else files[0].kind
            files = (
                replace(files[0], content=b"immutable conflicting bytes", kind=other_kind),
                *files[1:],
            )
        return replace(observed, files=files)

    result = verify_publication(prepared, replace(inputs, read_channel=read))
    affected = getattr(result, channel)
    assert affected.outcome == outcome
    assert affected.reasons == (reason,)
    assert result.completion is result.install is None
    assert calls == ["github", "pypi"]


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("publisher", "publisher and verifier"),
        ("credential", "literal boolean false"),
        ("digest", "capability receipt or signer"),
        ("issuer", "capability receipt or signer"),
        ("run", "exact execution"),
        ("expired", "does not cover readback"),
        ("clock", "trusted clock proof differs"),
    ],
)
def test_invalid_verifier_is_rejected_before_reading_channels(readback, change, reason) -> None:
    prepared, inputs, calls = readback
    run = inputs.run
    if change == "publisher":
        prepared = replace(prepared, publisher_person_id=run.signer.person_id)
    elif change == "credential":
        run = replace(
            run, capability=run.capability.model_copy(update={"publish_or_upload_capability": True})
        )
    elif change == "digest":
        run = replace(run, expected_capability_digest=_sha(b"wrong capability"))
    elif change == "issuer":
        run = replace(run, capability_issuer=run.signer)
    elif change == "run":
        run = replace(run, capability_run_id="other-occurrence")
    elif change == "clock":
        run = replace(
            run,
            clock_proof=run.clock_proof.model_copy(update={"subject_digest": _sha(b"wrong run")}),
        )
    else:
        end = run.capability.validity.expires_at_utc
        clock = run.clock_proof.model_copy(
            update={
                "subject_digest": readback_clock_subject_digest(run.run_id, run.started_at_utc, end)
            }
        )
        run = replace(run, completed_at_utc=end, clock_proof=clock)

    with pytest.raises(ValueError, match=reason):
        verify_publication(prepared, replace(inputs, run=run))
    assert calls == []


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("target", "approved target"),
        ("indexes", "production PyPI index alone"),
        ("origin", "approved production origin"),
        ("origin_partial_github", "approved production origin"),
        ("github_origin", "approved production origin"),
        ("direct_url", "direct URL evidence differs"),
        ("wheelhouse", "locked binary-only wheelhouse"),
        ("install_scope", "exact verifier and candidate"),
        ("metadata_command", "exact isolated origin probe"),
        ("shadowed_module", "package version or module origin differs"),
        ("record", "installed RECORD differ"),
        ("record_digest", "independent expected commitment"),
    ],
)
def test_completion_rejects_uncorrelated_download_and_install(readback, change, reason) -> None:
    prepared, inputs, calls = readback

    def read(target: PublicTarget) -> ChannelObservation:
        channel = inputs.read_channel(target)
        if target.channel == "github":
            if change == "origin_partial_github":
                return replace(channel, files=channel.files[1:])
            if change == "github_origin":
                first = replace(channel.files[0], origin="https://example.invalid")
                return replace(channel, files=(first, *channel.files[1:]))
            return channel
        if change == "target":
            return replace(channel, target=target.model_copy(update={"project": "other"}))
        if change == "indexes":
            return replace(channel, indexes=(PYPI_SIMPLE, "https://test.pypi.org/simple"))
        if change in {"origin", "origin_partial_github"}:
            return replace(
                channel,
                files=(
                    replace(channel.files[0], origin="https://example.invalid"),
                    *channel.files[1:],
                ),
            )
        return channel

    def install(wheel: RemoteFile) -> InstallObservation:
        calls.append("install")
        evidence = _install_observation(
            prepared,
            inputs.run,
            wheel,
            binary_only=change != "wheelhouse",
            wrong_scope=change == "install_scope",
            unrelated_probe=change == "metadata_command",
            wrong_module=change == "shadowed_module",
            direct_origin="file:///other/wheel.whl" if change == "direct_url" else None,
        )
        if change == "record":
            return replace(evidence, installed_record_bytes=b"changed")
        if change == "record_digest":
            return replace(evidence, expected_record_sha256=_sha(b"wrong"))
        return evidence

    with pytest.raises(ValueError, match=reason):
        verify_publication(prepared, replace(inputs, read_channel=read, read_install=install))


@pytest.mark.parametrize("change", ["signer", "original", "completion"])
def test_completion_requires_exact_verified_receipt_signatures(readback, change) -> None:
    prepared, inputs, _calls = readback

    def attest(contract: str, raw: bytes) -> VerifiedSignature:
        digest = _sha(raw)
        if change == "original" or (
            change == "completion" and contract == "preview-publication/v1"
        ):
            digest = _sha(b"wrong signed payload")
        signer = inputs.run.signer if change != "signer" else inputs.run.capability_issuer
        return VerifiedSignature(signer, contract, digest, json.loads(raw)["self_digest"])

    def reject_capture(*_args: object) -> None:
        pytest.fail("signature failure reached writer capture")

    with pytest.raises(ValueError, match="does not cover the exact root"):
        verify_publication(
            prepared,
            replace(inputs, verify_signature=attest),
            capture_writer=reject_capture,
        )


def test_canonical_install_mode_rejects_a_noncanonical_authenticated_original(readback) -> None:
    prepared, inputs, _calls = readback

    def read_install(wheel: RemoteFile) -> InstallObservation:
        evidence = inputs.read_install(wheel)
        original = b" " + evidence.record_bytes
        return replace(evidence, record_bytes=original, expected_record_sha256=_sha(original))

    with pytest.raises(ValueError, match="authenticated canonical original"):
        verify_publication(
            prepared, replace(inputs, read_install=read_install), require_canonical_install=True
        )


@pytest.mark.parametrize("different_bytes", [False, True])
def test_cross_channel_runtime_parity_binds_bytes_with_distinct_paths(
    readback, tmp_path: Path, different_bytes: bool
) -> None:
    prepared, inputs, _calls = readback
    github = prepared.github
    original_wheel = next(row for row in github.expected_inventory.entries if row.kind == "wheel")
    renamed = "renamed-preview.whl"
    changed = b"different wheel"
    entries = [
        row.model_copy(
            update={
                "path": renamed,
                "size": len(changed) if different_bytes else row.size,
                "sha256": _sha(changed) if different_bytes else row.sha256,
            }
        )
        if row == original_wheel
        else row
        for row in github.expected_inventory.entries
    ]
    ordered = tuple(sorted(entries, key=lambda row: row.path.encode("utf-8")))
    payload = github.model_dump(mode="json")
    payload["expected_inventory"] = ReleaseArtifactInventory(
        entries=ordered, set_digest=release_inventory_digest(ordered), count=len(ordered)
    )
    payload["signature_bundle_content_paths"] = tuple(
        row.path for row in ordered if row.kind != "signature_bundle"
    )
    prepared = replace(prepared, github=seal_release_root(ChannelArtifactManifest, payload))

    def observe(target: PublicTarget) -> ChannelObservation:
        observed = inputs.read_channel(target)
        if target.channel != "github":
            return observed
        return replace(
            observed,
            files=tuple(
                replace(file, path=renamed, content=changed if different_bytes else file.content)
                if file.path == original_wheel.path
                else file
                for file in observed.files
            ),
        )

    verifier = replace(inputs, read_channel=observe)
    if different_bytes:
        with pytest.raises(ValueError, match="common wheel and sdist differ"):
            verify_publication(prepared, verifier)
    else:
        result = verify_publication(
            prepared,
            replace(verifier, verify_signature=_fixture_signature(tmp_path, inputs.run.signer)),
        )
        assert result.completion is not None
