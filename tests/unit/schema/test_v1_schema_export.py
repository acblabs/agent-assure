"""Exact writer registration/export checks; no implementation acceptance."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest
from typer.testing import CliRunner

import agent_assure
from agent_assure import io_limits
from agent_assure.cli.main import app
from agent_assure.schema import export as schema_export
from agent_assure.schema import v1_authorization as authorization_wire
from agent_assure.schema import v1_dispatch as dispatch_wire
from agent_assure.schema import v1_evidence as evidence_wire
from agent_assure.schema import v1_product as product_wire
from agent_assure.schema import v1_release as release_wire
from agent_assure.schema import v1_rollback as rollback_wire
from agent_assure.schema import v1_statistics as statistics_wire
from agent_assure.schema import v1_topology as topology_wire
from agent_assure.schema.base import SCHEMA_VERSION
from agent_assure.schema.packet import EvidencePacket
from agent_assure.schema.v1_authorization import AuthorizationProofBundle
from agent_assure.schema.v1_base import V1_SCHEMA_CONTRACT_IDS, V1_WRITER_SCHEMA_VERSION
from agent_assure.schema.v1_compatibility import CompatibilityCell, CompatibilityMatrix
from agent_assure.schema.v1_identity import ModelIdentity, SignatureEnvelope, SourceEventIdentity
from scripts import check_frozen_schemas as frozen_check
from scripts import check_schema_staging as staging_check
from scripts import check_version_matches_tag as version_tag
from scripts import schema_versions
from scripts.schema_versions import (
    ALPHA_MATRIX_RESOURCE,
    ALPHA_PACKAGE_VERSION,
    DEVELOPMENT_PACKAGE_VERSION,
    PREVIEW_SCHEMA_DIRECTORY,
)

ROOT = Path(__file__).resolve().parents[3]

_EXPECTED_V1_MODELS: dict[str, schema_export.SchemaModel] = {
    "approval-allocation-proof-bundle/v1": AuthorizationProofBundle,
    "approval-receipt/v1": authorization_wire.ApprovalReceipt,
    "assurance-head-commit-proof/v1": release_wire.AssuranceHeadCommitProof,
    "assurance-registry-descriptor/v1": release_wire.AssuranceRegistryDescriptor,
    "assurance-release-head/v1": release_wire.AssuranceReleaseHead,
    "authorization-artifact/v1": authorization_wire.AuthorizationArtifact,
    "authorization-capability-preflight/v1": authorization_wire.AuthorizationCapabilityPreflight,
    "candidate-equivalence-transfer/v1": release_wire.CandidateEquivalenceTransfer,
    "candidate-install-verification/v1": release_wire.CandidateInstallVerification,
    "channel-artifact-manifest/v1": release_wire.ChannelArtifactManifest,
    "channel-publication-receipt/v1": release_wire.ChannelPublicationReceipt,
    "dispatch-context/v1": dispatch_wire.DispatchContext,
    "evidence-consumer-disposition/v1": evidence_wire.EvidenceConsumerDisposition,
    "evidence-consumer-drain-completion/v1": evidence_wire.EvidenceConsumerDrainCompletion,
    "exceptional-deployment-authorization/v1": rollback_wire.ExceptionalDeploymentAuthorization,
    "model-identity/v1": ModelIdentity,
    "optional-train-start-threshold-evaluation/v1": (
        product_wire.OptionalTrainStartThresholdEvaluation
    ),
    "pilot-bundle/v1": release_wire.PilotBundle,
    "pilot-readiness/v1": release_wire.PilotReadiness,
    "preview-publication/v1": release_wire.PreviewPublication,
    "product-evidence-snapshot/v1": product_wire.ProductEvidenceSnapshot,
    "product-exposure-floor-evaluation/v1": product_wire.ProductExposureFloorEvaluation,
    "product-gate-generation/v1": product_wire.ProductGateGeneration,
    "product-gate-producer-consumer-binding/v1": product_wire.ProductGateProducerConsumerBinding,
    "product-gate-record/v1": product_wire.ProductGateRecord,
    "product-gate-sequence-head/v1": product_wire.ProductGateSequenceHead,
    "product-gate-series-controller/v1": product_wire.ProductGateSeriesController,
    "product-gate-trusted-time-order/v1": product_wire.ProductGateTrustedTimeOrder,
    "product-threshold-definition/v1": product_wire.ProductThresholdDefinition,
    "profile-lifecycle-transition/v1": release_wire.ProfileLifecycleTransition,
    "qualification-bundle/v1": release_wire.QualificationBundle,
    "release-candidate-manifest/v1": release_wire.ReleaseCandidateManifest,
    "required-claim-manifest/v1": authorization_wire.RequiredClaimManifest,
    "rollback-consumption-receipt/v1": rollback_wire.RollbackConsumptionReceipt,
    "rollback-nonce-state/v1": rollback_wire.RollbackNonceState,
    "signature-envelope/v1": SignatureEnvelope,
    "source-event-identity/v1": SourceEventIdentity,
    "statistical-bundle-close-receipt/v1": statistics_wire.StatisticalBundleCloseReceipt,
    "statistical-checkpoint/v1": statistics_wire.StatisticalCheckpoint,
    "statistical-registration/v1": statistics_wire.StatisticalRegistration,
    "structural-exploratory-topology-report/v1": topology_wire.StructuralExploratoryTopologyReport,
    "veto-record/v1": authorization_wire.VetoRecord,
}


def test_legacy_payload_bytes_match_frozen_resources_before_persistence() -> None:
    """Verify the byte producer independently of the native output boundary."""
    frozen = ROOT / "schemas/v0.6.6"
    expected = {path.name: path.read_bytes() for path in frozen.glob("*.schema.json")}
    assert len(expected) == 58
    for payloads in (
        schema_export._writer_schema_payloads(),
        schema_export._writer_schema_payloads(SCHEMA_VERSION),
    ):
        actual = {f"{kind}.schema.json": payload.encode("utf-8") for kind, payload in payloads}
        assert actual == expected


def test_default_and_explicit_legacy_exports_preserve_all_58_frozen_bytes(tmp_path: Path) -> None:
    frozen = ROOT / "schemas/v0.6.6"
    expected = {path.name: path.read_bytes() for path in frozen.glob("*.schema.json")}
    assert len(expected) == 58
    default = schema_export.export_json_schemas(tmp_path / "default")
    explicit = schema_export.export_json_schemas(
        tmp_path / "explicit", writer_schema_version=SCHEMA_VERSION
    )
    assert {path.name: path.read_bytes() for path in default} == expected
    assert {path.name: path.read_bytes() for path in explicit} == expected


def test_v1_inventory_matches_the_exact_accepted_contract_ids() -> None:
    inventory = json.loads(
        (ROOT / "docs/governance/v1/sprint2/wire-contract-inventory.json").read_bytes()
    )
    assert V1_WRITER_SCHEMA_VERSION == "1.0.0rc1"
    assert isinstance(V1_SCHEMA_CONTRACT_IDS, tuple)
    assert len(V1_SCHEMA_CONTRACT_IDS) == len(set(V1_SCHEMA_CONTRACT_IDS)) == 42
    assert V1_SCHEMA_CONTRACT_IDS == tuple(inventory["production_wire_schema_contract_ids"])


def test_v1_catalog_is_immutable_and_records_only_actual_implemented_models() -> None:
    assert isinstance(schema_export._V1_SCHEMA_MODELS, MappingProxyType)
    assert dict(schema_export._V1_SCHEMA_MODELS) == _EXPECTED_V1_MODELS


@pytest.mark.parametrize(
    ("contract_id", "model"),
    [
        (contract_id, model)
        for contract_id, model in sorted(_EXPECTED_V1_MODELS.items())
        if contract_id != "source-event-identity/v1"
    ],
)
def test_implemented_artifact_schemas_require_exact_closed_identity(
    contract_id: str, model: schema_export.SchemaModel
) -> None:
    schema = schema_export._v1_schema_for_contract(contract_id, model)
    properties = schema["properties"]
    assert properties["contract_id"]["const"] == contract_id
    assert properties["artifact_kind"]["const"] == contract_id.removesuffix("/v1")
    assert properties["schema_version"]["const"] == V1_WRITER_SCHEMA_VERSION
    digest_key = "proof_bundle_digest" if model is AuthorizationProofBundle else "self_digest"
    assert digest_key in schema["required"]
    for definition in (schema, *schema.get("$defs", {}).values()):
        if definition.get("type") == "object":
            assert definition["additionalProperties"] is False
            assert set(definition["required"]) == set(definition["properties"])
            assert all("default" not in item for item in definition["properties"].values())


@pytest.mark.parametrize("existing", [False, True])
@pytest.mark.parametrize(
    "catalog_case", ["partial", "unknown", "same_count_wrong_set", "wrong_root", "wrong_source"]
)
def test_v1_rejection_never_creates_or_changes_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, existing: bool, catalog_case: str
) -> None:
    catalog: dict[str, schema_export.SchemaModel] = {
        "source-event-identity/v1": SourceEventIdentity,
    }
    if catalog_case == "unknown":
        catalog["unknown-contract/v1"] = SourceEventIdentity
    elif catalog_case == "same_count_wrong_set":
        # One real model is reused only as an adversarial mapping value. No
        # placeholder production models or allegedly valid complete set exist.
        catalog = dict.fromkeys(V1_SCHEMA_CONTRACT_IDS[:-1], SourceEventIdentity)
        catalog["unknown-contract/v1"] = SourceEventIdentity
        assert len(catalog) == 42
    elif catalog_case == "wrong_root":
        catalog = {"approval-receipt/v1": SourceEventIdentity}
    elif catalog_case == "wrong_source":
        catalog = {"source-event-identity/v1": EvidencePacket}
    monkeypatch.setattr(schema_export, "_V1_SCHEMA_MODELS", MappingProxyType(catalog))
    destination = tmp_path / "schemas"
    if existing:
        destination.mkdir()
        (destination / "sentinel").write_bytes(b"retain exact bytes")
    with pytest.raises(schema_export.SchemaExportError):
        schema_export.export_json_schemas(
            destination, writer_schema_version=V1_WRITER_SCHEMA_VERSION
        )
    if existing:
        assert {path.name: path.read_bytes() for path in destination.iterdir()} == {
            "sentinel": b"retain exact bytes",
        }
    else:
        assert not destination.exists()


def test_complete_v1_export_has_exact_resource_set_and_original_writer_identity(
    tmp_path: Path,
) -> None:
    destination = tmp_path / "v1.0.0rc1"
    paths = schema_export.export_json_schemas(
        destination, writer_schema_version=V1_WRITER_SCHEMA_VERSION
    )
    expected_names = {
        f"{contract_id.removesuffix('/v1')}.schema.json" for contract_id in V1_SCHEMA_CONTRACT_IDS
    }
    assert len(paths) == 42
    assert {path.name for path in destination.iterdir()} == expected_names
    for path in paths:
        schema = json.loads(path.read_bytes())
        kind = path.name.removesuffix(".schema.json")
        assert schema["$id"] == (
            f"https://acblabs.github.io/agent-assure/schemas/v1.0.0rc1/{kind}.schema.json"
        )
        field = "identity_contract_id" if kind == "source-event-identity" else "contract_id"
        assert field in schema["required"]
        assert schema["properties"][field]["const"] == f"{kind}/v1"
    assert SCHEMA_VERSION == "0.6.6"


def test_source_identity_override_has_no_generic_root_envelope() -> None:
    schema = schema_export._v1_schema_for_contract("source-event-identity/v1", SourceEventIdentity)
    properties = schema["properties"]
    assert isinstance(properties, dict)
    assert set(properties) == {
        "identity_contract_id",
        "run_id",
        "producer_id",
        "producer_epoch",
        "event_id",
    }
    assert "artifact_kind" not in properties
    assert "schema_version" not in properties


@pytest.mark.parametrize(
    "version", ["0.6.5", "1.0.0", "1.0.0rc01", "", " 0.6.6", None, True, 1, b"0.6.6"]
)
def test_unknown_writer_versions_are_exactly_rejected_before_output(
    tmp_path: Path, version: Any
) -> None:
    destination = tmp_path / "schemas"
    with pytest.raises(schema_export.SchemaExportError, match="unsupported writer"):
        schema_export.export_json_schemas(destination, writer_schema_version=version)
    assert not destination.exists()


@pytest.mark.parametrize("version", ["1.0.0rc1", "unknown"])
def test_cli_reports_unavailable_writer_as_exit_2_without_output(
    tmp_path: Path, version: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    if version == V1_WRITER_SCHEMA_VERSION:
        monkeypatch.setattr(
            schema_export,
            "_V1_SCHEMA_MODELS",
            MappingProxyType({"source-event-identity/v1": SourceEventIdentity}),
        )
    destination = tmp_path / "schemas"
    result = CliRunner().invoke(
        app,
        ["schema", "export", "--out", str(destination), "--writer-schema-version", version],
    )
    assert result.exit_code == 2
    assert "Schema export unavailable" in result.output
    assert not destination.exists()


def test_cli_exports_complete_new_writer_as_success(tmp_path: Path) -> None:
    destination = tmp_path / "schemas"
    result = CliRunner().invoke(
        app,
        [
            "schema",
            "export",
            "--out",
            str(destination),
            "--writer-schema-version",
            V1_WRITER_SCHEMA_VERSION,
        ],
    )
    assert result.exit_code == 0, result.output
    assert {path.name for path in destination.iterdir()} == {
        f"{contract_id.removesuffix('/v1')}.schema.json" for contract_id in V1_SCHEMA_CONTRACT_IDS
    }


def _preview_version_inputs(tmp_path: Path) -> tuple[list[str], Path, Path, Path]:
    pyproject = tmp_path / "pyproject.toml"
    package_init = tmp_path / "__init__.py"
    schema_base = tmp_path / "base.py"
    writer_base = tmp_path / "v1_base.py"
    schema_root = tmp_path / "schemas"
    pyproject.write_text('[project]\nversion = "1.0.0a3.dev0"\n', encoding="utf-8")
    package_init.write_text(
        '__version__ = "1.0.0a3.dev0"\nSCHEMA_VERSION = "0.6.6"\n', encoding="utf-8"
    )
    schema_base.write_text('SCHEMA_VERSION = "0.6.6"\n', encoding="utf-8")
    writer_base.write_text(
        'V1_WRITER_SCHEMA_VERSION: Final = "1.0.0rc1"\n'
        f"V1_SCHEMA_CONTRACT_IDS: Final[tuple[str, ...]] = {V1_SCHEMA_CONTRACT_IDS!r}\n",
        encoding="utf-8",
    )
    (schema_root / "v0.6.6").mkdir(parents=True)
    preview = schema_root / PREVIEW_SCHEMA_DIRECTORY
    preview.mkdir()
    matrix = preview / "compatibility-matrix.json"
    raw_schema = b"{}\n"
    cells = []
    for contract_id in V1_SCHEMA_CONTRACT_IDS:
        kind = contract_id.removesuffix("/v1")
        (preview / f"{kind}.schema.json").write_bytes(raw_schema)
        cells.append(
            CompatibilityCell(
                producer_package_version=DEVELOPMENT_PACKAGE_VERSION,
                writer_schema_version=V1_WRITER_SCHEMA_VERSION,
                artifact_kind=kind,
                reader_package_version=DEVELOPMENT_PACKAGE_VERSION,
                disposition="shape_and_integrity_only",
                minimum_reader_version=DEVELOPMENT_PACKAGE_VERSION,
                schema_resource_digest=f"sha256:{hashlib.sha256(raw_schema).hexdigest()}",
                semantic_replay_identity=None,
                migration_identity=None,
                losses=(),
                authorization_restrictions=("Synthetic shape-only test resource.",),
            )
        )
    preview_matrix = CompatibilityMatrix(
        format="agent-assure-compatibility-matrix/v1",
        cells=tuple(sorted(cells, key=CompatibilityCell.as_tuple)),
    )
    matrix.write_bytes(schema_export.compatibility_matrix_json_bytes(preview_matrix))
    args = [
        "--local-development",
        "--pyproject",
        str(pyproject),
        "--package-init",
        str(package_init),
        "--schema-base",
        str(schema_base),
        "--schema-root",
        str(schema_root),
    ]
    return args, matrix, schema_base, writer_base


def test_preview_version_rejects_counterfeit_complete_source_with_partial_catalog(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    args, matrix, schema_base, writer_base = _preview_version_inputs(tmp_path)
    with pytest.raises(ValueError):
        version_tag.normalize_tag(f"v{DEVELOPMENT_PACKAGE_VERSION}")
    monkeypatch.setattr(
        schema_export,
        "_V1_SCHEMA_MODELS",
        MappingProxyType({"source-event-identity/v1": SourceEventIdentity}),
    )
    monkeypatch.setattr(agent_assure, "__version__", DEVELOPMENT_PACKAGE_VERSION)
    assert version_tag.main(args) == 1
    assert "writer is incomplete" in capsys.readouterr().err

    matrix_bytes = matrix.read_bytes()
    matrix.unlink()
    assert version_tag.main(args) == 1
    assert "compatibility-matrix.json" in capsys.readouterr().err

    matrix.write_bytes(matrix_bytes)
    schema_base.write_text('SCHEMA_VERSION = "1.0.0rc1"\n', encoding="utf-8")
    assert version_tag.main(args) == 1
    assert "schema.base SCHEMA_VERSION" in capsys.readouterr().err

    schema_base.write_text('SCHEMA_VERSION = "0.6.6"\n', encoding="utf-8")
    writer_base.write_text('V1_WRITER_SCHEMA_VERSION: Final = "1.0.0rc2"\n', encoding="utf-8")
    assert version_tag.main(args) == 1
    assert "preview writer version" in capsys.readouterr().err


def test_preview_version_rejects_partial_extra_and_changed_resources(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args, matrix, _, _ = _preview_version_inputs(tmp_path)
    preview = matrix.parent
    missing_schema = preview / "veto-record.schema.json"
    missing_schema.unlink()
    assert version_tag.main(args) == 1
    assert "veto-record.schema.json" in capsys.readouterr().err

    missing_schema.write_bytes(b"{}\n")
    extra = preview / "unknown.schema.json"
    extra.write_bytes(b"{}\n")
    assert version_tag.main(args) == 1
    assert "unknown.schema.json" in capsys.readouterr().err

    extra.unlink()
    writer_base = tmp_path / "v1_base.py"
    writer_base.write_text(
        'V1_WRITER_SCHEMA_VERSION: Final = "1.0.0rc1"\n'
        'V1_SCHEMA_CONTRACT_IDS: Final[tuple[str, ...]] = ("source-event-identity/v1",)\n',
        encoding="utf-8",
    )
    assert version_tag.main(args) == 1
    assert "preview writer code roster differs" in capsys.readouterr().err


def test_preview_resource_census_rejects_first_excess_without_reading_past_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, matrix, _, writer_base = _preview_version_inputs(tmp_path)
    directory = matrix.parent
    names = sorted(path.name for path in directory.iterdir())
    assert len(names) == 43
    closed = False

    def entries() -> Iterator[SimpleNamespace]:
        for name in names:
            yield SimpleNamespace(name=name)
        yield SimpleNamespace(name="unexpected-preview.schema.json")
        raise AssertionError("preview validation enumerated past the first excess entry")

    @contextmanager
    def scandir(path: Path) -> Iterator[Iterator[SimpleNamespace]]:
        nonlocal closed
        assert path == directory
        try:
            yield entries()
        finally:
            closed = True

    monkeypatch.setattr(schema_versions, "os", SimpleNamespace(scandir=scandir))
    with pytest.raises(ValueError, match=r"more than 43 entries.*unexpected-preview"):
        schema_versions.validate_preview_resources(directory.parent, writer_base=writer_base)
    assert closed


def test_preview_version_rejects_a_42_only_matrix_against_canonical_legacy_projection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    args, matrix, _, _ = _preview_version_inputs(tmp_path)
    preview_only = CompatibilityMatrix.model_validate_json(matrix.read_bytes())
    legacy_cell = preview_only.cells[0].model_copy(
        update={
            "producer_package_version": "0.7.0",
            "writer_schema_version": "0.6.6",
            "artifact_kind": "evidence-packet",
            "disposition": "unsupported",
        }
    )
    canonical = CompatibilityMatrix(
        format="agent-assure-compatibility-matrix/v1",
        cells=tuple(sorted((*preview_only.cells, legacy_cell), key=CompatibilityCell.as_tuple)),
    )
    monkeypatch.setattr(agent_assure, "__version__", DEVELOPMENT_PACKAGE_VERSION)
    monkeypatch.setattr(
        schema_export,
        "build_preview_compatibility_matrix",
        lambda *, schema_root: canonical,
    )
    monkeypatch.setattr(
        io_limits,
        "read_file_bounded_at",
        lambda *_args, **_kwargs: SimpleNamespace(data=matrix.read_bytes()),
    )
    assert version_tag.main(args) == 1
    assert (
        "compatibility matrix differs from canonical source projection" in capsys.readouterr().err
    )


def test_preview_matrix_uses_one_bounded_rooted_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    args, matrix, _, _ = _preview_version_inputs(tmp_path)
    original_bytes = matrix.read_bytes()
    canonical = CompatibilityMatrix.model_validate_json(original_bytes)
    monkeypatch.setattr(agent_assure, "__version__", DEVELOPMENT_PACKAGE_VERSION)
    monkeypatch.setattr(
        schema_export,
        "build_preview_compatibility_matrix",
        lambda *, schema_root: canonical,
    )
    original_read_bytes = Path.read_bytes

    def no_ordinary_matrix_read(path: Path) -> bytes:
        if path == matrix:
            raise AssertionError("preview matrix was read outside the rooted file boundary")
        return original_read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", no_ordinary_matrix_read)
    calls: list[tuple[Path, str, int, str]] = []

    def rooted_matrix_read(
        root: Path, relative: str, *, max_bytes: int, label: str
    ) -> SimpleNamespace:
        calls.append((root, relative, max_bytes, label))
        return SimpleNamespace(data=original_bytes)

    monkeypatch.setattr(io_limits, "read_file_bounded_at", rooted_matrix_read)
    assert version_tag.main(args) == 0
    assert calls == [
        (
            matrix.parent.parent,
            f"{PREVIEW_SCHEMA_DIRECTORY}/compatibility-matrix.json",
            len(original_bytes),
            "preview compatibility matrix",
        )
    ]


@pytest.mark.parametrize("payload_case", ["mismatched", "oversized"])
def test_preview_matrix_rejects_invalid_rooted_read_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    payload_case: str,
) -> None:
    _, matrix, _, writer_base = _preview_version_inputs(tmp_path)
    original_bytes = matrix.read_bytes()
    canonical = CompatibilityMatrix.model_validate_json(original_bytes)
    monkeypatch.setattr(agent_assure, "__version__", DEVELOPMENT_PACKAGE_VERSION)
    monkeypatch.setattr(
        schema_export,
        "build_preview_compatibility_matrix",
        lambda *, schema_root: canonical,
    )
    returned_bytes = (
        bytes([original_bytes[0] ^ 1]) + original_bytes[1:]
        if payload_case == "mismatched"
        else original_bytes + b"\n"
    )
    calls: list[tuple[Path, str, int, str]] = []

    def rooted_matrix_read(
        root: Path, relative: str, *, max_bytes: int, label: str
    ) -> SimpleNamespace:
        calls.append((root, relative, max_bytes, label))
        return SimpleNamespace(data=returned_bytes)

    monkeypatch.setattr(io_limits, "read_file_bounded_at", rooted_matrix_read)
    with pytest.raises(
        ValueError, match="preview compatibility matrix differs from canonical source projection"
    ):
        schema_versions.validate_preview_resources(matrix.parent.parent, writer_base=writer_base)
    assert calls == [
        (
            matrix.parent.parent,
            f"{PREVIEW_SCHEMA_DIRECTORY}/compatibility-matrix.json",
            len(original_bytes),
            "preview compatibility matrix",
        )
    ]


def test_preview_version_never_passes_a_stable_release_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args, _, _, _ = _preview_version_inputs(tmp_path)
    assert version_tag.main([*args, "--require-stable"]) == 1
    stderr = capsys.readouterr().err
    assert "cannot be combined with a release-tag check" in stderr
    assert "could not read security support policy" not in stderr
    with pytest.raises(ValueError, match="X.Y.Z or X.Y.ZrcN"):
        version_tag.validate_version("1.0.0a4", source="synthetic")


def test_alpha_package_preflight_binds_a_distinct_catalog_and_preserves_legacy(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    args, historical_matrix, _, _ = _preview_version_inputs(tmp_path)
    args[0] = "--alpha-schema-package"
    for name in ("pyproject.toml", "__init__.py"):
        path = tmp_path / name
        payload = path.read_text(encoding="utf-8")
        path.write_text(
            payload.replace(DEVELOPMENT_PACKAGE_VERSION, ALPHA_PACKAGE_VERSION),
            encoding="utf-8",
        )
    historical = (ROOT / "schemas" / PREVIEW_SCHEMA_DIRECTORY / historical_matrix.name).read_bytes()
    historical_matrix.write_bytes(historical)
    alpha_catalog = tmp_path / ALPHA_MATRIX_RESOURCE
    alpha_catalog.parent.mkdir(parents=True)
    canonical = b'{ "synthetic_alpha_projection": true }\n'
    alpha_catalog.write_bytes(canonical)
    monkeypatch.setattr(agent_assure, "__version__", ALPHA_PACKAGE_VERSION)
    monkeypatch.setattr(
        schema_export, "build_preview_compatibility_matrix", lambda *, schema_root: object()
    )
    monkeypatch.setattr(schema_export, "compatibility_matrix_json_bytes", lambda _matrix: canonical)

    assert version_tag.main(args) == 0
    assert "alpha-schema-package: ok (1.0.0a4)" in capsys.readouterr().out
    for tag_args in (["v1.0.0a4"], ["--require-stable"]):
        assert version_tag.main([*args, *tag_args]) == 1
        assert "cannot be combined with a release-tag check" in capsys.readouterr().err

    alpha_catalog.write_bytes(b"{}\n")
    assert version_tag.main(args) == 1
    assert "differs from canonical source projection" in capsys.readouterr().err
    alpha_catalog.write_bytes(canonical)

    historical_matrix.write_bytes(bytes([historical[0] ^ 1]) + historical[1:])
    assert version_tag.main(args) == 1
    stderr = capsys.readouterr().err
    assert "historical compatibility matrix differs from its reviewed bytes" in stderr
    assert alpha_catalog.read_bytes() == canonical


def test_script_writer_selection_preserves_legacy_defaults_and_uses_exact_preview_paths() -> None:
    legacy_staging = staging_check.parse_args([])
    assert legacy_staging.writer_schema_version == SCHEMA_VERSION == "0.6.6"
    assert legacy_staging.out == staging_check.DEFAULT_OUT
    legacy_frozen = frozen_check.parse_args([])
    assert legacy_frozen.writer_schema_version == SCHEMA_VERSION
    assert legacy_frozen.schema_dir == frozen_check.DEFAULT_SCHEMA_DIR
    preview_staging = staging_check.parse_args(
        ["--writer-schema-version", V1_WRITER_SCHEMA_VERSION]
    )
    assert preview_staging.out == staging_check.DEFAULT_OUT / PREVIEW_SCHEMA_DIRECTORY
    preview_frozen = frozen_check.parse_args(["--writer-schema-version", V1_WRITER_SCHEMA_VERSION])
    assert preview_frozen.schema_dir == frozen_check.ROOT / "schemas" / PREVIEW_SCHEMA_DIRECTORY


def test_staging_script_exports_genuine_complete_rc1_resources(tmp_path: Path) -> None:
    destination = tmp_path / PREVIEW_SCHEMA_DIRECTORY
    assert (
        staging_check.main(
            ["--writer-schema-version", V1_WRITER_SCHEMA_VERSION, "--out", str(destination)]
        )
        == 0
    )
    actual = {path.name: path.read_bytes() for path in destination.iterdir()}
    expected = {
        f"{kind}.schema.json": payload.encode("utf-8")
        for kind, payload in schema_export._writer_schema_payloads(V1_WRITER_SCHEMA_VERSION)
    }
    assert len(actual) == 42
    assert actual == expected
    assert "compatibility-matrix.json" not in actual
    assert SCHEMA_VERSION == "0.6.6"


def test_script_legacy_default_and_explicit_exports_preserve_58_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    expected = {
        path.name: path.read_bytes() for path in (ROOT / "schemas/v0.6.6").glob("*.schema.json")
    }
    assert len(expected) == 58
    default = tmp_path / "default"
    explicit = tmp_path / "explicit"
    monkeypatch.setattr(staging_check, "DEFAULT_OUT", default)
    assert staging_check.main([]) == 0
    assert (
        staging_check.main(["--writer-schema-version", SCHEMA_VERSION, "--out", str(explicit)]) == 0
    )
    assert {path.name: path.read_bytes() for path in default.iterdir()} == expected
    assert {path.name: path.read_bytes() for path in explicit.iterdir()} == expected
    assert frozen_check.check_frozen_schema_dir(default) == []
    assert (
        frozen_check.check_frozen_schema_dir(explicit, writer_schema_version=SCHEMA_VERSION) == []
    )


@pytest.mark.parametrize("version", ["unknown", "1.0.0", "1.0.0rc01", " 0.6.6"])
@pytest.mark.parametrize("script", [staging_check, frozen_check])
def test_script_unknown_writer_rejected_before_export_or_resource_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    version: str,
    script: Any,
) -> None:
    destination = tmp_path / "absent"

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("unknown writer reached a persistence/resource operation")

    monkeypatch.setattr(script, "export_json_schemas", forbidden)
    if script is frozen_check:
        monkeypatch.setattr(script, "validate_preview_resources", forbidden)
    option = "--out" if script is staging_check else "--schema-dir"
    with pytest.raises(SystemExit) as caught:
        script.main(["--writer-schema-version", version, option, str(destination)])
    assert caught.value.code == 2
    assert not destination.exists()


def test_frozen_helper_unknown_writer_rejected_before_any_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("unknown writer reached temporary output")

    monkeypatch.setattr(frozen_check.tempfile, "TemporaryDirectory", forbidden)
    with pytest.raises(schema_export.SchemaExportError, match="unsupported writer"):
        frozen_check.check_frozen_schema_dir(tmp_path, writer_schema_version="unknown")
    assert list(tmp_path.iterdir()) == []


def _genuine_preview_frozen_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Use actual model bytes and the complete canonical legacy+preview matrix."""
    schema_root = tmp_path / "schemas"
    for wire in sorted({wire for _, wire in schema_export._TAG_VERIFIED_LEGACY_PRODUCER_WRITERS}):
        target = schema_root / f"v{wire}"
        target.mkdir(parents=True)
        for resource in (ROOT / "schemas" / f"v{wire}").glob("*.schema.json"):
            (target / resource.name).write_bytes(resource.read_bytes())
    preview = schema_root / PREVIEW_SCHEMA_DIRECTORY
    schema_export.export_json_schemas(preview, writer_schema_version=V1_WRITER_SCHEMA_VERSION)
    monkeypatch.setattr(agent_assure, "__version__", DEVELOPMENT_PACKAGE_VERSION)
    matrix = schema_export.build_preview_compatibility_matrix(schema_root=schema_root)
    (preview / "compatibility-matrix.json").write_bytes(
        schema_export.compatibility_matrix_json_bytes(matrix)
    )
    return preview


def test_preview_frozen_helper_validates_complete_model_equal_43_file_set_read_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preview = _genuine_preview_frozen_tree(tmp_path, monkeypatch)
    before = {path.name: path.read_bytes() for path in preview.iterdir()}
    assert len(before) == 43

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("preview frozen checking must not export temporary resources")

    monkeypatch.setattr(frozen_check, "export_json_schemas", forbidden)
    monkeypatch.setattr(frozen_check.tempfile, "TemporaryDirectory", forbidden)
    assert (
        frozen_check.check_frozen_schema_dir(
            preview, writer_schema_version=V1_WRITER_SCHEMA_VERSION
        )
        == []
    )
    assert {path.name: path.read_bytes() for path in preview.iterdir()} == before


@pytest.mark.parametrize(
    "mutation", ["missing_matrix", "changed_matrix", "missing_schema", "changed_schema_and_digest"]
)
def test_preview_frozen_helper_rejects_missing_or_tampered_real_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    preview = _genuine_preview_frozen_tree(tmp_path, monkeypatch)
    matrix = preview / "compatibility-matrix.json"
    resource = preview / "veto-record.schema.json"
    if mutation == "missing_matrix":
        matrix.unlink()
    elif mutation == "changed_matrix":
        raw = matrix.read_bytes()
        altered = raw.replace(b'"shape_and_integrity_only"', b'"unsupported"', 1)
        assert altered != raw
        matrix.write_bytes(altered)
    elif mutation == "missing_schema":
        resource.unlink()
    else:
        schema = json.loads(resource.read_bytes())
        schema["title"] = "CounterfeitVetoRootWithUnchangedIdentity"
        raw_schema = (json.dumps(schema, indent=2, sort_keys=True) + "\n").encode("utf-8")
        resource.write_bytes(raw_schema)
        payload = json.loads(matrix.read_bytes())
        for cell in payload["cells"]:
            if (
                cell["writer_schema_version"] == V1_WRITER_SCHEMA_VERSION
                and cell["artifact_kind"] == "veto-record"
            ):
                cell["schema_resource_digest"] = f"sha256:{hashlib.sha256(raw_schema).hexdigest()}"
        matrix.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    before = {path.name: path.read_bytes() for path in preview.iterdir()}
    failures = frozen_check.check_frozen_schema_dir(
        preview, writer_schema_version=V1_WRITER_SCHEMA_VERSION
    )
    assert failures
    if mutation == "changed_matrix":
        assert any(
            "compatibility matrix differs from canonical source projection" in item
            for item in failures
        )
    if mutation == "changed_schema_and_digest":
        assert any("preview schema resource differs from its model" in item for item in failures)
    assert {path.name: path.read_bytes() for path in preview.iterdir()} == before


def test_preview_frozen_helper_never_substitutes_a_valid_sibling_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preview = _genuine_preview_frozen_tree(tmp_path, monkeypatch)
    other = preview.parent / "different-requested-directory"
    other.mkdir()
    assert frozen_check.check_frozen_schema_dir(
        other, writer_schema_version=V1_WRITER_SCHEMA_VERSION
    ) == [f"preview frozen directory must be named {PREVIEW_SCHEMA_DIRECTORY}"]
