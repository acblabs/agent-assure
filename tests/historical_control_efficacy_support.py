"""Load actual historical synthetic producer outputs for current reader tests.

No producer runs in the development lane. These inputs retain the historical
producer and evaluator identities; validation and all consumer assertions run
against the current package.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any

from agent_assure import __version__
from agent_assure.canonical.digests import sha256_hexdigest
from agent_assure.controls import efficacy as control_efficacy
from agent_assure.fixtures.loader import compiled_suite_digest
from agent_assure.io_limits import load_json_bytes_bounded, read_file_bounded_at
from agent_assure.mutation.execution import validated_runset_projection
from agent_assure.schema.campaign import (
    CORE_MUTATION_OPERATOR_IDS,
    AssuranceMutationCampaign,
    AssuranceMutationCatalog,
    MutationCampaignCompletion,
    MutationCampaignMode,
)
from agent_assure.schema.common import LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE
from agent_assure.schema.suite import CompiledSuite
from agent_assure.schema.validation import validate_loaded_artifact_model

_ROOT = Path(__file__).resolve().parent / "fixtures" / "historical" / "v0.7.0"
_MANIFEST = "control-efficacy-provenance.json"
# Exact retained manifest generated using the pinned genuine historical wheel.
_EXPECTED_MANIFEST_SHA256 = (
    "sha256:d600987e26eb2291a740359ab98581e3d92249237e03f4cccf6624b9b9eb639b"
)
_MAX_MANIFEST_BYTES = 32 * 1024
_MAX_FIXTURE_BYTES = 2 * 1024 * 1024
_DROP_OPERATOR = "drop-material-evidence-link"
_FILES = {
    "full": "control-efficacy-full.json",
    "drop_operator": "control-efficacy-drop-operator.json",
}


@dataclass(frozen=True, slots=True)
class HistoricalControlEfficacyInputs:
    """Only the two genuine typed projections used by the consumer tests."""

    catalog: AssuranceMutationCatalog
    campaign: AssuranceMutationCampaign


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _digest(data: bytes) -> str:
    return "sha256:" + sha256(data).hexdigest()


def _read(name: str, max_bytes: int) -> bytes:
    return read_file_bounded_at(
        _ROOT,
        name,
        max_bytes=max_bytes,
        label="historical control-efficacy fixture",
    ).data


def _manifest() -> dict[str, Any]:
    data = _read(_MANIFEST, _MAX_MANIFEST_BYTES)
    _require(_digest(data) == _EXPECTED_MANIFEST_SHA256, "historical fixture manifest differs")
    value = load_json_bytes_bounded(data, max_bytes=_MAX_MANIFEST_BYTES, label=_MANIFEST)
    _require(
        value.get("format") == "agent-assure-historical-control-efficacy-fixture-provenance/1"
        and value.get("authorization_effect") == "none"
        and value.get("synthetic_test_fixture_only") is True
        and value.get("tag") == "refs/tags/v0.7.0"
        and value.get("tag_object") == "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
        and value.get("commit") == "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"
        and value.get("helper_blob") == "fdea39719faf2c48d4c44a42a3032d0331422ed8"
        and value.get("producer_package_version") == "0.7.0"
        and value.get("wheel_filename") == "agent_assure-0.7.0-py3-none-any.whl"
        and value.get("campaign_seed") == 7331
        and value.get("generated_at") == "2026-08-08T00:00:00Z"
        and value.get("evaluation_date") == "2026-08-08"
        and isinstance(value.get("fixtures"), dict)
        and set(value["fixtures"]) == set(_FILES),
        "historical fixture provenance differs from the selected historical baseline",
    )
    return value


def _load_pair(
    selection: str,
    manifest: dict[str, Any],
    source_digest: str,
    suite_digest: str,
) -> HistoricalControlEfficacyInputs:
    name = _FILES[selection]
    record = manifest["fixtures"][selection]
    _require(
        isinstance(record, dict) and record.get("file") == name,
        "historical fixture record identity differs",
    )
    data = _read(name, _MAX_FIXTURE_BYTES)
    _require(
        len(data) == record["bytes"] and _digest(data) == record["sha256"],
        "historical fixture bytes differ",
    )
    value = load_json_bytes_bounded(data, max_bytes=_MAX_FIXTURE_BYTES, label=name)
    _require(
        set(value) == {"format", "selection", "catalog", "campaign"}
        and value["format"] == "agent-assure-historical-control-efficacy-fixture/1"
        and value["selection"] == selection
        and isinstance(value["catalog"], dict)
        and isinstance(value["campaign"], dict),
        "historical fixture envelope differs",
    )
    catalog = validate_loaded_artifact_model(
        value["catalog"], AssuranceMutationCatalog, kind="assurance-mutation-catalog"
    )
    campaign = validate_loaded_artifact_model(
        value["campaign"], AssuranceMutationCampaign, kind="assurance-mutation-campaign"
    )
    expected_selection = CORE_MUTATION_OPERATOR_IDS if selection == "full" else (_DROP_OPERATOR,)
    _require(
        catalog.model_dump(mode="json", warnings="error") == value["catalog"]
        and campaign.model_dump(mode="json", warnings="error") == value["campaign"]
        and catalog.catalog_digest == record["catalog_digest"]
        and campaign.campaign_digest == record["campaign_digest"]
        and campaign.producer_version == "0.7.0"
        and campaign.campaign_seed == manifest["campaign_seed"]
        and campaign.suite_digest == manifest["suite_digest"] == suite_digest
        and campaign.source_digest == manifest["source_digest"] == source_digest
        and campaign.mode is MutationCampaignMode.full_report
        and campaign.completion is MutationCampaignCompletion.complete
        and campaign.canonical_operator_order == CORE_MUTATION_OPERATOR_IDS
        and campaign.selected_operator_order
        == campaign.executed_operator_order
        == expected_selection
        and list(expected_selection) == record["selected_operator_order"]
        and not campaign.pending_operator_order
        and all(
            entry.result.evaluator_implementation_version == "0.7.0"
            and entry.result.evaluator_implementation_digest
            == record["evaluator_implementation_digest"]
            and entry.result.evaluation_date == manifest["evaluation_date"]
            for entry in campaign.operator_results
        ),
        "historical typed projection differs from fixture identity",
    )
    control_efficacy._validate_catalog_campaign_binding(catalog, campaign)
    return HistoricalControlEfficacyInputs(catalog=catalog, campaign=campaign)


def load_historical_control_efficacy_inputs(
    suite: CompiledSuite,
    source_payload: dict[str, object],
    *,
    operator_ids: tuple[str, ...],
) -> HistoricalControlEfficacyInputs:
    """Read and validate the two exact immutable fixtures against today's test subject."""
    _require(
        __version__ == LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE == "1.0.0a3.dev0",
        "historical fixture substitution is only for the exact adopted development package",
    )
    _require(operator_ids in ((), (_DROP_OPERATOR,)), "historical selection is not archived")
    _, projected_source = validated_runset_projection(source_payload)
    source_digest = sha256_hexdigest(projected_source)
    suite_digest = compiled_suite_digest(suite)
    manifest = _manifest()
    full = _load_pair("full", manifest, source_digest, suite_digest)
    drop = _load_pair("drop_operator", manifest, source_digest, suite_digest)
    _require(
        full.catalog == drop.catalog
        and tuple(
            entry for entry in full.campaign.operator_results if entry.operator_id == _DROP_OPERATOR
        )
        == drop.campaign.operator_results,
        "historical full and filtered campaign identities disagree",
    )
    # Freshly projected typed values are returned on every invocation. Nothing
    # is regenerated from or represented as the installed development producer.
    return drop if operator_ids else full
