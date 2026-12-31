"""Installed, adapter-driven Sprint 4 preparation and independent read-back."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from agent_assure.alpha_publication_authority import WriterCapture, read_release_original
from agent_assure.alpha_publication_prepare import (
    AlphaAuthority,
    AlphaDraftAuthority,
    AlphaSelection,
    PreparedAlphaPublication,
    UnsignedAlphaManifestDraft,
    prepare_alpha_publication,
    prepare_unsigned_alpha_manifests,
    write_candidate_manifest,
    write_channel_manifest,
)
from agent_assure.alpha_publication_verify import (
    PublicationReadback,
    VerifierInputs,
    verify_publication,
)
from agent_assure.schema.v1_digest_graph import V1DigestGraph, V1DigestResolver
from agent_assure.schema.v1_release import ReleaseCandidateManifest


@dataclass(frozen=True)
class PreparationInputs:
    selection: AlphaSelection
    candidate_original: bytes
    staged_bytes: Mapping[str, bytes]
    github_graph: V1DigestGraph
    pypi_graph: V1DigestGraph


@dataclass(frozen=True)
class ChannelOriginals:
    github: bytes
    pypi: bytes


@dataclass(frozen=True)
class ApprovedPreparation:
    prepared: PreparedAlphaPublication
    candidate_original: bytes
    channel_originals: ChannelOriginals


def draft(
    inputs: PreparationInputs, *, authority: AlphaDraftAuthority, resolver: V1DigestResolver
) -> UnsignedAlphaManifestDraft:
    """Measure the exact two manifests for separate approval without channel access."""
    return prepare_unsigned_alpha_manifests(
        inputs.selection,
        inputs.candidate_original,
        inputs.staged_bytes,
        authority=authority,
        resolver=resolver,
        github_graph=inputs.github_graph,
        pypi_graph=inputs.pypi_graph,
    )


def prepare(
    inputs: PreparationInputs,
    *,
    authority: AlphaAuthority,
    resolver: V1DigestResolver,
    capture_writer: WriterCapture | None = None,
) -> ApprovedPreparation:
    """Check current approvals before returning or recording approved originals."""
    selection = inputs.selection
    prepared = prepare_alpha_publication(
        selection,
        inputs.candidate_original,
        inputs.staged_bytes,
        authority=authority,
        resolver=resolver,
        github_graph=inputs.github_graph,
        pypi_graph=inputs.pypi_graph,
    )
    candidate = read_release_original(
        ReleaseCandidateManifest,
        inputs.candidate_original,
        contract_id="release-candidate-manifest/v1",
        original_digest=selection.candidate_original_sha256,
        projection_digest=selection.candidate.candidate_manifest_digest,
        scope_digest=selection.scope_digest,
    )
    candidate_original = write_candidate_manifest(candidate)
    if candidate_original != inputs.candidate_original:
        raise ValueError("candidate writer bytes differ from the independently selected original")
    originals = ChannelOriginals(
        write_channel_manifest(prepared.github), write_channel_manifest(prepared.pypi)
    )
    if capture_writer is not None:
        capture_writer(candidate.contract_id, candidate_original, candidate.digest_graph)
        capture_writer(prepared.github.contract_id, originals.github, prepared.github.digest_graph)
        capture_writer(prepared.pypi.contract_id, originals.pypi, prepared.pypi.digest_graph)
    return ApprovedPreparation(prepared, candidate_original, originals)


def read_back(
    inputs: PreparationInputs,
    channel_originals: ChannelOriginals,
    *,
    authority: AlphaAuthority,
    resolver: V1DigestResolver,
    verifier: VerifierInputs,
    capture_writer: WriterCapture | None = None,
) -> PublicationReadback:
    """Rebind the serialized approval before contacting either read-only channel."""
    approved = prepare(inputs, authority=authority, resolver=resolver)
    if (
        type(channel_originals.github) is not bytes
        or type(channel_originals.pypi) is not bytes
        or channel_originals != approved.channel_originals
    ):
        raise ValueError("channel original bytes differ from the two approved manifests")
    return verify_publication(
        approved.prepared,
        verifier,
        require_canonical_install=True,
        capture_writer=capture_writer,
    )
