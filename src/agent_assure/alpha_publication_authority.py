"""Exact original-byte bindings at the installed alpha authority boundary."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import TypeVar

from agent_assure.canonical.v1 import inspect_v1_original_content
from agent_assure.schema.v1_digest_graph import V1DigestGraph
from agent_assure.schema.v1_release import ReleaseArtifact

WriterCapture = Callable[[str, bytes, V1DigestGraph], None]
_Artifact = TypeVar("_Artifact", bound=ReleaseArtifact)


def original_sha256(original: bytes) -> str:
    return "sha256:" + hashlib.sha256(original).hexdigest()


def read_release_original(
    model_type: type[_Artifact],
    original: bytes,
    *,
    contract_id: str,
    original_digest: str,
    projection_digest: str,
    scope_digest: str,
) -> _Artifact:
    """Rebind original bytes to commitments supplied by the caller's authority."""
    measured = inspect_v1_original_content(
        original,
        expected_contract_id=contract_id,
        expected_original_sha256=original_digest,
        expected_projection_digest=projection_digest,
    )
    artifact = model_type.model_validate_json(measured.canonical_original_bytes)
    artifact.digest_graph.assert_subject(
        contract_id=contract_id, instance_id=artifact.instance_id, scope_digest=scope_digest
    )
    if artifact.scope_digest != scope_digest:
        raise ValueError("release original differs from the selected execution scope")
    return artifact
