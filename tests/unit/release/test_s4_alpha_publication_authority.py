"""Exercise the independent approval and exact original-byte boundary."""

from __future__ import annotations

import pytest

from agent_assure.alpha_publication_authority import read_release_original
from agent_assure.schema.v1_release import ReleaseCandidateManifest
from tests.unit.release.test_s4_alpha_publication_prepare import fixture_digest, make_alpha_fixture

_CONTRACT = "release-candidate-manifest/v1"


def test_releases_only_the_selected_original_and_graph_scope() -> None:
    fixture = make_alpha_fixture()
    selection = fixture.selection
    candidate = read_release_original(
        ReleaseCandidateManifest,
        fixture.candidate_original,
        contract_id=_CONTRACT,
        original_digest=selection.candidate_original_sha256,
        projection_digest=selection.candidate.candidate_manifest_digest,
        scope_digest=selection.scope_digest,
    )
    assert candidate.candidate == selection.candidate.subject
    assert candidate.digest_graph.subject.scope_digest == selection.scope_digest


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ("original", "raw bytes"),
        ("projection", "projection digest"),
        ("scope", "different subject"),
    ],
)
def test_original_binding_holds_substituted_inputs(change: str, message: str) -> None:
    fixture = make_alpha_fixture()
    selection = fixture.selection
    with pytest.raises(ValueError, match=message):
        read_release_original(
            ReleaseCandidateManifest,
            fixture.candidate_original + (b"\n" if change == "original" else b""),
            contract_id=_CONTRACT,
            original_digest=selection.candidate_original_sha256,
            projection_digest=(
                fixture_digest(b"different projection")
                if change == "projection"
                else selection.candidate.candidate_manifest_digest
            ),
            scope_digest=fixture_digest(b"different scope")
            if change == "scope"
            else selection.scope_digest,
        )
