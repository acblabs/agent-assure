"""Test-only readback of exact, genuine v0.7.0 synthetic generation inputs.

Each caller uses a newly owned test directory or an independent typed snapshot.
The archived artifacts retain their original producer identity.
"""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from typing import Literal

from agent_assure import __version__
from agent_assure.canonical.digests import sha256_hexdigest
from agent_assure.fixtures.loader import compiled_suite_digest
from agent_assure.io_limits import load_json_bytes_bounded, read_file_bounded_at
from agent_assure.mutation.campaign import MutationCampaignExecution
from agent_assure.mutation.execution import MutationExecution, validated_runset_projection
from agent_assure.schema.campaign import AssuranceMutationCampaign, AssuranceMutationCatalog
from agent_assure.schema.common import LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE
from agent_assure.schema.mutation import AssuranceEvidenceDescriptor, AssuranceMutationResult
from agent_assure.schema.suite import CompiledSuite
from agent_assure.schema.validation import validate_loaded_artifact_model

_ROOT = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "historical"
    / "v0.7.0"
    / "mutation-generation-inputs"
)
_PROVENANCE_SHA256 = "746d9bfc7024c925fc8b0d422c48d6328101ec3db4923260a42f3987fe47bcf8"
_PROVENANCE_MAX_BYTES = 16 * 1024
_MEMBER_MAX_BYTES = 512 * 1024
_OPERATOR = "drop-material-evidence-link"
_GENERATED_AT = "2026-07-20T00:00:00Z"
_SINGLE_FILES = (
    "assurance-evidence-descriptor.json",
    "assurance-mutation-result.json",
    "mutated-runset.json",
    "mutation-generation-manifest.json",
)
_CAMPAIGN_FILES = (
    "assurance-mutation-campaign.json",
    "assurance-mutation-catalog.json",
    "mutation-campaign-generation-manifest.json",
    "operator-000-evidence-descriptor.json",
    "operator-000-mutation-result.json",
    "operator-000-mutated-runset.json",
)
SingleGeneration = Literal["seed1", "seed17"]
Generation = Literal["seed1", "seed17", "campaign-seed17"]
_EXPECTED_MEMBERS = {
    *(f"{label}/{name}" for label in ("seed1", "seed17") for name in _SINGLE_FILES),
    *(f"campaign-seed17/{name}" for name in _CAMPAIGN_FILES),
    "original-results.xml",
    "prior-concurrency-results.xml",
}


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _read(name: str, *, max_bytes: int) -> bytes:
    return read_file_bounded_at(
        _ROOT, name, max_bytes=max_bytes, label="historical generation test input"
    ).data


def _archive_members() -> dict[str, bytes]:
    _require(
        __version__ == LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE == "1.0.0a3.dev0",
        "historical generation fixture is development-only setup",
    )
    raw = _read("provenance.json", max_bytes=_PROVENANCE_MAX_BYTES)
    _require(sha256(raw).hexdigest() == _PROVENANCE_SHA256, "historical provenance differs")
    metadata = load_json_bytes_bounded(
        raw, max_bytes=_PROVENANCE_MAX_BYTES, label="historical generation provenance"
    )
    _require(
        metadata.get("format") == "agent-assure-s3e3-historical-normal-generation-inputs/1"
        and metadata.get("authorization_effect") == "none"
        and metadata.get("historical_package_version") == "0.7.0"
        and metadata.get("historical_tag_object") == "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
        and metadata.get("historical_commit") == "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"
        and metadata.get("historical_source_path")
        == "tests/integration/test_controls_mutate_cli.py"
        and metadata.get("historical_source_sha256")
        == "0039b5b614467e1dd8076dc39d11295e4e9cf8deeeaa08d9f09677ccbf3a25ae"
        and metadata.get("historical_wheel_sha256")
        == "sha256:d91ba532a4b8f81d8308d8988c71c71500328a87c501c234905a5a4e4e70a623"
        and isinstance(metadata.get("members"), list)
        and len(metadata["members"]) == len(_EXPECTED_MEMBERS),
        "historical generation provenance identity differs",
    )
    records = metadata["members"]
    _require(
        all(
            isinstance(record, dict) and set(record) == {"path", "sha256", "size_bytes"}
            for record in records
        )
        and {record["path"] for record in records} == _EXPECTED_MEMBERS,
        "historical generation member roster differs",
    )
    result: dict[str, bytes] = {}
    for record in records:
        name = record["path"]
        raw = _read(name, max_bytes=_MEMBER_MAX_BYTES)
        _require(
            len(raw) == record["size_bytes"] and sha256(raw).hexdigest() == record["sha256"],
            "historical generation member differs: " + name,
        )
        result[name] = raw
    return result


def _object(members: dict[str, bytes], label: str, name: str) -> dict[str, object]:
    return load_json_bytes_bounded(
        members[f"{label}/{name}"], max_bytes=_MEMBER_MAX_BYTES, label="historical " + name
    )


def _single_execution(
    members: dict[str, bytes],
    label: SingleGeneration,
    suite: CompiledSuite,
    source_payload: dict[str, object],
) -> MutationExecution:
    result_payload = _object(members, label, "assurance-mutation-result.json")
    descriptor_payload = _object(members, label, "assurance-evidence-descriptor.json")
    mutated_payload = _object(members, label, "mutated-runset.json")
    result = validate_loaded_artifact_model(
        result_payload, AssuranceMutationResult, kind="assurance-mutation-result"
    )
    descriptor = validate_loaded_artifact_model(
        descriptor_payload, AssuranceEvidenceDescriptor, kind="assurance-evidence-descriptor"
    )
    _, source_projection = validated_runset_projection(source_payload)
    _, mutated_projection = validated_runset_projection(mutated_payload)
    suite_digest = compiled_suite_digest(suite)
    _require(
        result.model_dump(mode="json", warnings="error") == result_payload
        and descriptor.model_dump(mode="json", warnings="error") == descriptor_payload
        and result.operator_id == _OPERATOR
        and result.seed == (1 if label == "seed1" else 17)
        and result.evaluator_implementation_version == "0.7.0"
        and descriptor.producer.version == "0.7.0"
        and result.source_digest == descriptor.subject.digest == sha256_hexdigest(source_projection)
        and descriptor.scope.suite_digest == suite_digest
        and any(dependency.digest == result.result_digest for dependency in descriptor.dependencies)
        and mutated_projection == mutated_payload
        and result.mutated_digest == sha256_hexdigest(mutated_projection)
        and descriptor.validity.generated_at == _GENERATED_AT,
        "historical single-generation input does not bind to the supplied exact source and suite",
    )
    return MutationExecution(
        result=result,
        evidence_descriptor=descriptor,
        mutated_payload=mutated_payload,
        suite_digest=suite_digest,
        generated_at=_GENERATED_AT,
    )


def load_historical_mutation_execution(
    label: SingleGeneration, suite: CompiledSuite, source_payload: dict[str, object]
) -> MutationExecution:
    """Read independently validated normal historical result/descriptor data."""
    return _single_execution(_archive_members(), label, suite, source_payload)


def _campaign_execution(
    members: dict[str, bytes], suite: CompiledSuite, source_payload: dict[str, object]
) -> MutationCampaignExecution:
    label = "campaign-seed17"
    execution = _single_execution(members, "seed17", suite, source_payload)
    catalog = validate_loaded_artifact_model(
        _object(members, label, "assurance-mutation-catalog.json"),
        AssuranceMutationCatalog,
        kind="assurance-mutation-catalog",
    )
    campaign = validate_loaded_artifact_model(
        _object(members, label, "assurance-mutation-campaign.json"),
        AssuranceMutationCampaign,
        kind="assurance-mutation-campaign",
    )
    _require(
        campaign.producer_version == "0.7.0"
        and campaign.campaign_seed == 17
        and campaign.catalog_digest == catalog.catalog_digest
        and campaign.source_digest == execution.result.source_digest
        and campaign.suite_digest == execution.suite_digest
        and campaign.selected_operator_order == campaign.executed_operator_order == (_OPERATOR,)
        and not campaign.pending_operator_order
        and len(campaign.operator_results) == 1
        and campaign.operator_results[0].result == execution.result
        and members[f"{label}/operator-000-evidence-descriptor.json"]
        == members["seed17/assurance-evidence-descriptor.json"]
        and members[f"{label}/operator-000-mutation-result.json"]
        == members["seed17/assurance-mutation-result.json"]
        and members[f"{label}/operator-000-mutated-runset.json"]
        == members["seed17/mutated-runset.json"],
        "historical campaign source and typed member identities differ",
    )
    return MutationCampaignExecution(
        catalog=catalog, campaign=campaign, operator_executions=(execution,)
    )


def load_historical_mutation_campaign(
    suite: CompiledSuite, source_payload: dict[str, object]
) -> MutationCampaignExecution:
    """Read the original campaign and its bound execution as a typed snapshot."""
    return _campaign_execution(_archive_members(), suite, source_payload)


def write_historical_mutation_generation(
    label: Generation, directory: Path, suite: CompiledSuite, source_payload: dict[str, object]
) -> None:
    """Copy only verified original members into a newly owned test directory."""
    members = _archive_members()
    if label == "campaign-seed17":
        _campaign_execution(members, suite, source_payload)
        names = _CAMPAIGN_FILES
    else:
        _single_execution(members, label, suite, source_payload)
        names = _SINGLE_FILES
    directory.mkdir(exist_ok=False)
    for name in names:
        with (directory / name).open("xb") as stream:
            stream.write(members[f"{label}/{name}"])
