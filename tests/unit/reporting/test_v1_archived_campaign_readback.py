"""Read-only checks of the checked-in synthetic 0.6.6 campaign archive.

The historical archive is never regenerated, signed, or edited. Deliberately
invalid test copies remain local to tmp_path. No mutation execution is used.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from agent_assure.canonical.digests import sha256_hexdigest
from agent_assure.mutation.campaign import mutation_campaign_exit_code
from agent_assure.reporting.campaign import (
    validate_mutation_campaign_artifact_generation,
)
from agent_assure.schema.campaign import AssuranceMutationCampaign, AssuranceMutationCatalog
from agent_assure.schema.common import LegacyEmissionUnsupportedError
from agent_assure.schema.mutation import AssuranceEvidenceDescriptor, AssuranceMutationResult
from agent_assure.schema.validation import validate_artifact_payload

_ARCHIVE = (
    Path(__file__).resolve().parents[3]
    / "evidence"
    / "synthetic"
    / "release-control-efficacy"
    / "mutation-results"
)
_MANIFEST = "mutation-campaign-generation-manifest.json"
_CATALOG = "assurance-mutation-catalog.json"
_CAMPAIGN = "assurance-mutation-campaign.json"


def _read(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_bytes())
    assert isinstance(value, dict)
    return value


@pytest.fixture
def archived_copy(tmp_path: Path) -> Path:
    destination = tmp_path / "historical-campaign"
    shutil.copytree(_ARCHIVE, destination)
    return destination


def test_archived_campaign_and_every_descriptor_retain_exact_bound_identities() -> None:
    manifest = _read(_ARCHIVE / _MANIFEST)
    assert manifest["generation_digest"] == sha256_hexdigest(
        {key: value for key, value in manifest.items() if key != "generation_digest"}
    )
    assert len(manifest["artifacts"]) == 23
    assert {entry["filename"] for entry in manifest["artifacts"]} == {
        path.name for path in _ARCHIVE.glob("*.json") if path.name != _MANIFEST
    }
    for entry in manifest["artifacts"]:
        assert entry["present"] is True
        assert (
            hashlib.sha256((_ARCHIVE / entry["filename"]).read_bytes()).hexdigest()
            == entry["sha256"]
        )

    catalog_payload = _read(_ARCHIVE / _CATALOG)
    campaign_payload = _read(_ARCHIVE / _CAMPAIGN)
    assert validate_artifact_payload(catalog_payload, "assurance-mutation-catalog")
    assert validate_artifact_payload(campaign_payload, "assurance-mutation-campaign")
    catalog = AssuranceMutationCatalog.model_validate(catalog_payload)
    campaign = AssuranceMutationCampaign.model_validate(campaign_payload)
    assert catalog.catalog_digest == campaign.catalog_digest == manifest["catalog_digest"]
    assert campaign.campaign_digest == manifest["campaign_digest"]
    assert len(campaign.operator_results) == len(catalog.operators) == 7
    assert mutation_campaign_exit_code(campaign) == 0  # Historical state, not a current verdict.

    for index, entry in enumerate(campaign.operator_results):
        result_payload = _read(_ARCHIVE / f"operator-{index:03}-mutation-result.json")
        descriptor_payload = _read(_ARCHIVE / f"operator-{index:03}-evidence-descriptor.json")
        assert validate_artifact_payload(result_payload, "assurance-mutation-result")
        assert validate_artifact_payload(descriptor_payload, "assurance-evidence-descriptor")
        result = AssuranceMutationResult.model_validate(result_payload)
        descriptor = AssuranceEvidenceDescriptor.model_validate(descriptor_payload)
        assert result == entry.result
        assert result.state.value == "caught"
        assert result.operator_id == catalog.operators[index].descriptor.operator_id
        assert result.operator_digest == catalog.operators[index].descriptor.operator_digest
        assert result.source_digest == campaign.source_digest == descriptor.subject.digest
        assert descriptor.scope.suite_digest == campaign.suite_digest
        assert descriptor.result.state.value == "supported"
        assert descriptor.result.verdict_bearing is True  # Archived content only.
        assert result.result_digest in {dependency.digest for dependency in descriptor.dependencies}
        changed_path = _ARCHIVE / f"operator-{index:03}-mutated-runset.json"
        changed_payload = _read(changed_path)
        assert validate_artifact_payload(changed_payload, "run-set")
        assert sha256_hexdigest(changed_payload) == result.mutated_digest


def test_dev_generation_reader_fails_closed_when_descriptor_projection_requires_legacy_writer(
    archived_copy: Path,
) -> None:
    # All exact archive bytes are present, but this reader also performs a
    # producer-side descriptor projection. That operation is unsupported in
    # the selected dev-only wheel; do not override it to simulate acceptance.
    before = {path.name: path.read_bytes() for path in archived_copy.glob("*.json")}
    with pytest.raises(
        LegacyEmissionUnsupportedError,
        match="LEGACY_EMISSION_UNSUPPORTED_FOR_DEVELOPMENT_PACKAGE: build_evidence_descriptor",
    ):
        validate_mutation_campaign_artifact_generation(archived_copy)
    assert {path.name: path.read_bytes() for path in archived_copy.glob("*.json")} == before


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ([], "manifest root must be an object"),
        ({}, "manifest fields are invalid"),
    ],
)
def test_generation_reader_rejects_non_manifest_json(
    archived_copy: Path, payload: object, message: str
) -> None:
    (archived_copy / _MANIFEST).write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        validate_mutation_campaign_artifact_generation(archived_copy)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("contract_id", "unsupported", "manifest contract is unsupported"),
        ("catalog_digest", "bad", "catalog digest"),
        ("campaign_digest", None, "campaign digest"),
        ("artifacts", None, "manifest has no artifact list"),
        ("generation_digest", "0" * 64, "manifest digest does not match"),
    ],
)
def test_generation_reader_rejects_invalid_manifest_identity(
    archived_copy: Path, field: str, value: object, message: str
) -> None:
    manifest_path = archived_copy / _MANIFEST
    payload = _read(manifest_path)
    payload[field] = value
    manifest_path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        validate_mutation_campaign_artifact_generation(archived_copy)


def _rewrite_test_manifest(path: Path, payload: dict[str, Any]) -> None:
    # Recalculate only the test copy's self-checksum to isolate deeper shape
    # and binding validation. No signature or trusted identifier is produced.
    payload["generation_digest"] = sha256_hexdigest(
        {key: value for key, value in payload.items() if key != "generation_digest"}
    )
    path.write_text(json.dumps(payload), encoding="utf-8")


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("filename", "unrecognized-report.json", "filename is invalid"),
        ("role", 1, "role is invalid"),
        ("operator_id", 1, "operator ID is invalid"),
        ("present", 1, "presence must be boolean"),
        ("sha256", "bad", "artifact digest"),
        ("role", "unexpected-role", "artifact order is invalid"),
        ("present", False, "artifact order is invalid"),
    ],
)
def test_generation_reader_rejects_invalid_child_manifest_fields(
    archived_copy: Path, field: str, value: object, message: str
) -> None:
    path = archived_copy / _MANIFEST
    manifest = _read(path)
    manifest["artifacts"][0][field] = value
    _rewrite_test_manifest(path, manifest)
    with pytest.raises(ValueError, match=message):
        validate_mutation_campaign_artifact_generation(archived_copy)


@pytest.mark.parametrize(
    ("mode", "message"),
    [
        ("short", "manifest is incomplete"),
        ("extra-field", "entry fields are invalid"),
        ("non-object", "entry must be an object"),
        ("reordered", "artifact order is invalid"),
        ("catalog", "catalog digest is not bound"),
        ("campaign", "campaign digest is not bound"),
    ],
)
def test_generation_reader_rejects_inconsistent_inventory_bindings(
    archived_copy: Path, mode: str, message: str
) -> None:
    path = archived_copy / _MANIFEST
    manifest = _read(path)
    if mode == "short":
        manifest["artifacts"].pop()
    elif mode == "extra-field":
        manifest["artifacts"][0]["unexpected"] = True
    elif mode == "non-object":
        manifest["artifacts"][0] = None
    elif mode == "reordered":
        manifest["artifacts"][0], manifest["artifacts"][1] = (
            manifest["artifacts"][1],
            manifest["artifacts"][0],
        )
    else:
        assert mode in {"catalog", "campaign"}
        manifest[f"{mode}_digest"] = "1" * 64
    _rewrite_test_manifest(path, manifest)
    with pytest.raises(ValueError, match=message):
        validate_mutation_campaign_artifact_generation(archived_copy)


@pytest.mark.parametrize(
    ("mode", "message"),
    [
        ("missing", "committed mutation campaign artifact is missing"),
        ("byte-drift", "committed mutation campaign artifact digest does not match"),
        ("unexpected", "unexpected mutation campaign artifact is present"),
        ("foreign", "mixes single and campaign generation namespaces"),
    ],
)
def test_generation_reader_rejects_missing_changed_or_foreign_local_artifacts(
    archived_copy: Path, mode: str, message: str
) -> None:
    path = archived_copy / "operator-006-evidence-descriptor.json"
    if mode == "missing":
        path.unlink()
    elif mode == "byte-drift":
        path.write_bytes(path.read_bytes() + b"\n")
    elif mode == "unexpected":
        (archived_copy / "operator-999-evidence-descriptor.json").write_text("{}")
    else:
        assert mode == "foreign"
        (archived_copy / "assurance-evidence-descriptor.json").write_text("{}")
    with pytest.raises(ValueError, match=message):
        validate_mutation_campaign_artifact_generation(archived_copy)
