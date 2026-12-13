"""Read a genuine historical synthetic execution for current writer preflight tests."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from typing import Any

from agent_assure import __version__
from agent_assure.canonical.digests import sha256_hexdigest
from agent_assure.fixtures.loader import compiled_suite_digest
from agent_assure.io_limits import load_json_bytes_bounded, read_file_bounded_at
from agent_assure.mutation.campaign import MutationCampaignExecution
from agent_assure.mutation.execution import MutationExecution, validated_runset_projection
from agent_assure.schema.campaign import (
    AssuranceMutationCampaign,
    AssuranceMutationCatalog,
    MutationCampaignCompletion,
    MutationCampaignMode,
)
from agent_assure.schema.common import LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE
from agent_assure.schema.mutation import (
    AssuranceEvidenceDescriptor,
    AssuranceMutationResult,
    MutationResultState,
)
from agent_assure.schema.suite import CompiledSuite
from agent_assure.schema.validation import validate_loaded_artifact_model

_ROOT = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "historical"
    / "v0.7.0"
    / "campaign-writer-preflight"
)
_MANIFEST_SHA256 = "sha256:cb81617352ea59351f2def5cd956721ebaa64e5fdef1fccb2146fed869141540"
_OPERATOR_ID = "drop-material-evidence-link"
_MAX_MANIFEST_BYTES = 16 * 1024
_MAX_EXECUTION_BYTES = 1024 * 1024
_MAX_JUNIT_BYTES = 8 * 1024


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _digest(raw: bytes) -> str:
    return "sha256:" + sha256(raw).hexdigest()


def _read(name: str, maximum: int) -> bytes:
    return read_file_bounded_at(
        _ROOT, name, max_bytes=maximum, label="historical campaign writer preflight fixture"
    ).data


def _read_member(name: str, record: dict[str, Any], maximum: int) -> bytes:
    data = _read(name, maximum)
    _require(
        record.get("file") == name
        and record.get("bytes") == len(data)
        and record.get("sha256") == _digest(data),
        "historical campaign writer archive member differs: " + name,
    )
    return data


def load_historical_campaign_writer_execution(
    suite: CompiledSuite, source_payload: dict[str, object]
) -> MutationCampaignExecution:
    """Supply the exact archived baseline; do not execute or emulate a legacy producer."""
    _require(
        __version__ == LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE == "1.0.0a3.dev0",
        "historical writer fixture is limited to the adopted development lane",
    )
    manifest_raw = _read("provenance.json", _MAX_MANIFEST_BYTES)
    _require(_digest(manifest_raw) == _MANIFEST_SHA256, "historical provenance differs")
    manifest = load_json_bytes_bounded(
        manifest_raw, max_bytes=_MAX_MANIFEST_BYTES, label="historical campaign writer provenance"
    )
    _require(
        manifest.get("format") == "agent-assure-historical-campaign-writer-preflight-provenance/1"
        and manifest.get("authorization_effect") == "none"
        and manifest.get("synthetic_test_fixture_only") is True
        and manifest.get("tag") == "refs/tags/v0.7.0"
        and manifest.get("tag_object") == "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
        and manifest.get("commit") == "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"
        and manifest.get("producer_package_version") == "0.7.0"
        and manifest.get("campaign_seed") == 17
        and manifest.get("generated_at") == "2026-07-20T00:00:00Z"
        and manifest.get("evaluation_date") == "2026-07-20"
        and manifest.get("selected_operator_order") == [_OPERATOR_ID],
        "historical campaign writer provenance identity differs",
    )
    _read_member("original-results.xml", manifest["historical_junit"], _MAX_JUNIT_BYTES)
    data = _read_member("execution.json", manifest["fixture"], _MAX_EXECUTION_BYTES)
    value = load_json_bytes_bounded(data, max_bytes=_MAX_EXECUTION_BYTES, label="execution.json")
    _require(
        set(value) == {"format", "catalog", "campaign", "operator_executions"}
        and value["format"] == "agent-assure-historical-campaign-writer-preflight/1"
        and isinstance(value["operator_executions"], list)
        and len(value["operator_executions"]) == 1,
        "historical campaign writer fixture shape differs",
    )
    catalog = validate_loaded_artifact_model(
        value["catalog"], AssuranceMutationCatalog, kind="assurance-mutation-catalog"
    )
    campaign = validate_loaded_artifact_model(
        value["campaign"], AssuranceMutationCampaign, kind="assurance-mutation-campaign"
    )
    entry = value["operator_executions"][0]
    _require(
        isinstance(entry, dict)
        and set(entry)
        == {"result", "evidence_descriptor", "mutated_payload", "suite_digest", "generated_at"}
        and isinstance(entry["mutated_payload"], dict),
        "historical operator execution shape differs",
    )
    result = validate_loaded_artifact_model(
        entry["result"], AssuranceMutationResult, kind="assurance-mutation-result"
    )
    descriptor = validate_loaded_artifact_model(
        entry["evidence_descriptor"],
        AssuranceEvidenceDescriptor,
        kind="assurance-evidence-descriptor",
    )
    _, source_projection = validated_runset_projection(source_payload)
    _, mutated_projection = validated_runset_projection(entry["mutated_payload"])
    source_digest = sha256_hexdigest(source_projection)
    mutated_digest = sha256_hexdigest(mutated_projection)
    _require(
        catalog.model_dump(mode="json", warnings="error") == value["catalog"]
        and campaign.model_dump(mode="json", warnings="error") == value["campaign"]
        and result.model_dump(mode="json", warnings="error") == entry["result"]
        and descriptor.model_dump(mode="json", warnings="error") == entry["evidence_descriptor"]
        and catalog.catalog_digest == manifest["catalog_digest"] == campaign.catalog_digest
        and campaign.campaign_digest == manifest["campaign_digest"]
        and campaign.producer_version == "0.7.0"
        and campaign.campaign_seed == manifest["campaign_seed"]
        and campaign.mode is MutationCampaignMode.full_report
        and campaign.completion is MutationCampaignCompletion.complete
        and campaign.selected_operator_order == campaign.executed_operator_order == (_OPERATOR_ID,)
        and not campaign.pending_operator_order
        and campaign.suite_digest == manifest["suite_digest"] == compiled_suite_digest(suite)
        and campaign.source_digest == manifest["source_digest"] == source_digest
        and len(campaign.operator_results) == 1
        and campaign.operator_results[0].result == result
        and result.state is MutationResultState.caught
        and result.result_digest == manifest["result_digest"]
        and result.evaluator_implementation_version == "0.7.0"
        and result.evaluator_implementation_digest == manifest["evaluator_implementation_digest"]
        and result.evaluation_date == manifest["evaluation_date"]
        and descriptor.evidence_digest == manifest["descriptor_digest"]
        and descriptor.producer.version == "0.7.0"
        and descriptor.subject.digest == result.source_digest == campaign.source_digest
        and any(dependency.digest == result.result_digest for dependency in descriptor.dependencies)
        and mutated_projection == entry["mutated_payload"]
        and mutated_digest == result.mutated_digest == manifest["mutated_digest"]
        and entry["suite_digest"] == campaign.suite_digest
        and entry["generated_at"] == manifest["generated_at"],
        "historical campaign writer execution does not bind its exact original inputs",
    )
    return MutationCampaignExecution(
        catalog=catalog,
        campaign=campaign,
        operator_executions=(
            MutationExecution(
                result=result,
                evidence_descriptor=descriptor,
                mutated_payload=entry["mutated_payload"],
                suite_digest=entry["suite_digest"],
                generated_at=entry["generated_at"],
            ),
        ),
    )
