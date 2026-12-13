"""Current root-level consumers of actual successful historical efficacy flows."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel

from agent_assure.controls.efficacy import evaluate_control_efficacy_gate
from agent_assure.io_limits import load_json_bytes_bounded, read_file_bounded_at
from agent_assure.onboarding.controls_mutation import parse_controls_mutation_config
from agent_assure.schema.campaign import AssuranceMutationCampaign, AssuranceMutationCatalog
from agent_assure.schema.common import GateState
from agent_assure.schema.efficacy import (
    ControlEfficacyReport,
    ControlEfficacySemanticState,
    ExactRate,
    ThreatScopeSemanticState,
)
from agent_assure.schema.packet import EvidencePacket
from agent_assure.schema.validation import validate_artifact, validate_loaded_artifact_model

_ROOT = (
    Path(__file__).resolve().parents[2]
    / "fixtures"
    / "historical"
    / "v0.7.0"
    / "control-efficacy-positive-roots"
)
_PROVENANCE_SHA256 = "d3d4e71776beea6cd2e1b1ee5340b00a46a99fe4f8a96fb72645d8869c22302c"
_MAX_ROOT_BYTES = 512 * 1024
_DROP_OPERATOR = "drop-material-evidence-link"
_MULTI_SELECTION = (_DROP_OPERATOR, "replay-duplicate-case-observation")
_Model = TypeVar("_Model", bound=BaseModel)


def _read(name: str) -> bytes:
    return read_file_bounded_at(
        _ROOT, name, max_bytes=_MAX_ROOT_BYTES, label="historical positive efficacy fixture"
    ).data


def _archive() -> dict[str, bytes]:
    raw = _read("provenance.json")
    assert sha256(raw).hexdigest() == _PROVENANCE_SHA256
    manifest = load_json_bytes_bounded(raw, max_bytes=_MAX_ROOT_BYTES, label="provenance.json")
    assert manifest["format"] == "agent-assure-historical-positive-efficacy-root-provenance/1"
    assert manifest["authorization_effect"] == "none"
    assert manifest["synthetic_test_fixture_only"] is True
    assert manifest["producer_package_version"] == "0.7.0"
    assert manifest["tag"] == "refs/tags/v0.7.0"
    assert manifest["tag_object"] == "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
    assert manifest["commit"] == "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"
    assert manifest["original_junit"] == {"tests": 2, "errors": 0, "failures": 0, "skipped": 0}
    assert manifest["full_generation_reader_qualified"] is False
    assert manifest["release_authority"] is False
    artifacts: dict[str, Any] = manifest["artifacts"]
    assert set(artifacts) == {
        "passing-report.json",
        "unknown-report.json",
        "single-campaign.json",
        "single-config.yaml",
        "multi-report.json",
        "multi-campaign.json",
        "multi-config.yaml",
        "multi-packet.json",
        "catalog.json",
        "original-results.xml",
    }
    result = {}
    for name, identity in artifacts.items():
        data = _read(name)
        assert len(data) == identity["bytes"]
        assert "sha256:" + sha256(data).hexdigest() == identity["sha256"]
        result[name] = data
    return result


def _root_model(data: bytes, model: type[_Model], kind: str) -> _Model:
    payload = load_json_bytes_bounded(data, max_bytes=_MAX_ROOT_BYTES, label=kind)
    projection = validate_loaded_artifact_model(payload, model, kind=kind)
    assert projection.model_dump(mode="json", warnings="error") == payload
    return projection


def test_genuine_historical_positive_reports_preserve_current_typed_facts(tmp_path: Path) -> None:
    archive = _archive()
    catalog = _root_model(
        archive["catalog.json"], AssuranceMutationCatalog, "assurance-mutation-catalog"
    )
    campaign = _root_model(
        archive["single-campaign.json"], AssuranceMutationCampaign, "assurance-mutation-campaign"
    )
    passing = _root_model(
        archive["passing-report.json"], ControlEfficacyReport, "control-efficacy-report"
    )
    unknown = _root_model(
        archive["unknown-report.json"], ControlEfficacyReport, "control-efficacy-report"
    )
    config = parse_controls_mutation_config(archive["single-config.yaml"])
    assert config.package_version == campaign.producer_version == "0.7.0"
    assert campaign.selected_operator_order == config.operator_ids == (_DROP_OPERATOR,)
    for name, report in (("passing-report.json", passing), ("unknown-report.json", unknown)):
        # Exercise the real path-level single-root validator on unchanged bytes in
        # the owned temporary directory. No generation directory is assembled.
        path = tmp_path / name
        path.write_bytes(archive[name])
        assert validate_artifact(path, "control-efficacy-report") == "pydantic+jsonschema"
        assert report.catalog_digest == campaign.catalog_digest == catalog.catalog_digest
        assert report.campaign_digest == campaign.campaign_digest
        assert report.source_digest == campaign.source_digest
        assert report.required_operator_ids == (_DROP_OPERATOR,)
        assert report.catalog_kill_rate == ExactRate.from_counts(1, 1)
        assert report.semantic_state is ControlEfficacySemanticState.all_evaluated_applicable_caught
    assert passing.unknown_applicability_count == 0
    assert passing.threat_scope_state is ThreatScopeSemanticState.all_applicable_challenged
    assert unknown.unknown_applicability_count == 1
    assert unknown.unknown_applicability_threat_ids == ("AML.T0067.000",)
    assert unknown.threat_scope_state is ThreatScopeSemanticState.unknown_applicability
    assert evaluate_control_efficacy_gate(passing, config.control_efficacy).state is GateState.pass_
    assert evaluate_control_efficacy_gate(unknown, config.control_efficacy).state is GateState.warn


def test_genuine_historical_multi_packet_preserves_current_custom_profile(tmp_path: Path) -> None:
    archive = _archive()
    catalog = _root_model(
        archive["catalog.json"], AssuranceMutationCatalog, "assurance-mutation-catalog"
    )
    campaign = _root_model(
        archive["multi-campaign.json"], AssuranceMutationCampaign, "assurance-mutation-campaign"
    )
    report = _root_model(
        archive["multi-report.json"], ControlEfficacyReport, "control-efficacy-report"
    )
    packet = _root_model(archive["multi-packet.json"], EvidencePacket, "evidence-packet")
    config = parse_controls_mutation_config(archive["multi-config.yaml"])
    assert config.package_version == campaign.producer_version == "0.7.0"
    assert campaign.selected_operator_order == config.operator_ids == _MULTI_SELECTION
    assert report.catalog_digest == campaign.catalog_digest == catalog.catalog_digest
    assert report.campaign_digest == campaign.campaign_digest
    assert report.source_digest == campaign.source_digest
    assert report.catalog_kill_rate == ExactRate.from_counts(2, 2)
    assert report.semantic_state is ControlEfficacySemanticState.all_evaluated_applicable_caught
    assert packet.control_efficacy == report
    assert packet.control_efficacy_gate_profile == config.control_efficacy
    assert packet.control_efficacy_gate_profile.profile_id == "integration/custom-efficacy"
    assert packet.control_efficacy_gate == evaluate_control_efficacy_gate(
        report, config.control_efficacy
    )
    assert packet.control_efficacy_gate.state is GateState.warn
    artifact_digests = {digest.role: digest.sha256 for digest in packet.artifact_digests}
    assert (
        artifact_digests["control-efficacy-report"]
        == sha256(archive["multi-report.json"]).hexdigest()
    )
    assert (
        artifact_digests["control-efficacy-onboarding-config"]
        == sha256(archive["multi-config.yaml"]).hexdigest()
    )
    packet_path = tmp_path / "multi-packet.json"
    packet_path.write_bytes(archive["multi-packet.json"])
    assert validate_artifact(packet_path, "evidence-packet") == "pydantic+jsonschema"
