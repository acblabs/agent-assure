"""Opt-in installed-wheel probe, also executable with an isolated runtime Python.

Run directly with ``<clean-venv>/python -I <this-file> <fixture-checkout>``.
Only the pinned fixture bytes are read from the checkout; imports and matrix
resources must be installed-wheel paths. This does not test an editable install.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tomllib
from importlib.metadata import version
from pathlib import Path

MATRIX_DIGEST = "sha256:871646cd5e417b21bcd811610c3c4d69d5a1f5e669ab2e69c8f9632e7600aff0"
RUN_DIGEST = "sha256:66a91bbc01ab62000e91bf6670c487e153d8e5336330430bbf6c1917779c4ceb"


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def installed_probe(checkout: Path) -> dict[str, object]:
    from agent_assure.canonical.jcs import canonical_bytes
    from agent_assure.schema import v1_migration as migration
    from agent_assure.schema.validation import inspect_installed_reader_compatibility

    checkout = checkout.resolve(strict=True)
    module_path = Path(migration.__file__).resolve(strict=True)
    assert module_path.is_relative_to(Path(sys.prefix).resolve())
    assert not module_path.is_relative_to(checkout)
    assert not Path.cwd().resolve().is_relative_to(checkout)
    project = tomllib.loads((checkout / "pyproject.toml").read_text(encoding="utf-8"))
    selected_version = project["project"]["version"]
    assert selected_version in {"1.0.0a3.dev0", "1.0.0a4"}
    assert version("agent-assure") == selected_version
    if selected_version == "1.0.0a4":
        matrix_path = (
            checkout / "src/agent_assure/schema_resources/package/1.0.0a4/compatibility-matrix.json"
        )
        matrix_digest = _digest(matrix_path.read_bytes())
    else:
        matrix_digest = MATRIX_DIGEST
    raw = (checkout / "tests/fixtures/run_record.json").read_bytes()
    assert _digest(raw) == RUN_DIGEST
    reference = migration.HistoricalSourceReference(
        source_digest=RUN_DIGEST,
        producer_package_version="0.3.0",
        writer_schema_version="0.2.0",
        artifact_kind="agent-run-record",
        expected_matrix_digest=matrix_digest,
    )
    output = migration.inspect_historical_migration(
        raw, source=reference, recipe="preserve-original/v1"
    )
    migration.verify_historical_inspection(
        output, raw=raw, source=reference, recipe="preserve-original/v1"
    )
    assert (
        output.original_bytes == raw
        and output.binding.reader_disposition == "shape_and_integrity_only"
    )
    assert (
        output.binding.authorization_effect == "none"
        and not output.binding.registered_matrix_migration
    )
    absent = inspect_installed_reader_compatibility(
        producer_package_version="0.3.0",
        writer_schema_version="0.3.0",
        artifact_kind="agent-run-record",
        expected_matrix_digest=matrix_digest,
    )
    assert (
        absent.disposition == "unsupported" and absent.reason == "SCHEMA_COMPATIBILITY_CELL_ABSENT"
    )
    archive = canonical_bytes(
        {
            "schema_version": "0.4.3",
            "runset_id": "historical-runset",
            "state": "pass",
            "findings": [
                {
                    "finding_id": "contradictory-finding",
                    "case_id": "case-a",
                    "state": "fail",
                    "reason_code": "POLICY_FAILED",
                    "message": "a failing finding cannot support a pass verdict",
                }
            ],
        }
    )
    archived = migration.inspect_historical_migration(
        archive,
        source=migration.HistoricalSourceReference(
            source_digest=_digest(archive),
            producer_package_version="0.4.4",
            writer_schema_version="0.4.3",
            artifact_kind="evaluation-summary",
            expected_matrix_digest=matrix_digest,
        ),
        recipe="preserve-original/v1",
    )
    assert (
        json.loads(archived.target_projection)["source_reader_disposition"]
        == "shape_and_integrity_only"
    )
    assert not archived.binding.authorization_semantics_eligible
    report = (
        checkout / "tests/golden/reports/evidence-sensitivity-responsive.v0.6.4.json"
    ).read_bytes()
    # The source digest is independently pinned by the reviewed data seed.
    assert (
        _digest(report) == "sha256:cdebe5949ae2b90bac2a0f1a79e515368f096ce984daf2c1ba58b30c4cf2af89"
    )
    report_ref = migration.HistoricalSourceReference(
        source_digest=_digest(report),
        producer_package_version="0.6.4",
        writer_schema_version="0.6.4",
        artifact_kind="evidence-sensitivity-report",
        expected_matrix_digest=matrix_digest,
    )
    retained = migration.inspect_historical_migration(
        report, source=report_ref, recipe="preserve-original/v1"
    )
    assert (
        retained.original_bytes == report and not retained.binding.authorization_semantics_eligible
    )
    try:
        migration.inspect_historical_migration(report, source=report_ref, recipe="metadata-only/v1")
    except ValueError as exc:
        assert str(exc) == migration.MIGRATION_LOSSY_AUTHORIZATION_DOWNGRADE_REJECTED
    else:
        raise AssertionError("unclassified lossy authorization downgrade accepted")
    seed = json.loads((checkout / "tests/fixtures/v1/schema/schema-002-case.json").read_bytes())
    source_bytes = canonical_bytes(seed["available_facts"])
    result = migration.inspect_transport_migration(
        source_bytes,
        expected_source_digest=_digest(source_bytes),
        attempt=migration.TransportMigrationAttempt.model_validate(seed["migration_attempt"]),
    )
    assert result.binding.reason == seed["expected"]["reason"]
    projection = json.loads(result.target_projection)
    assert projection["transport_ordinal"] == 17 and projection["happens_before"] == []
    assert (
        projection["authoritative_source_sequence"] is None
        and projection["producer_terminal_count"] is None
    )
    return {
        "status": "passed",
        "installed_package_version": version("agent-assure"),
        "module_path": str(module_path),
        "matrix_sha256": matrix_digest,
        "historical_source_sha256": RUN_DIGEST,
        "historical_derived_identity": output.derived_identity,
        "archival_derived_identity": archived.derived_identity,
        "schema_002_derived_identity": result.derived_identity,
        "authorization_effect": "none",
        "absent_cell": absent.reason,
        "legacy_report_lossy_downgrade": "rejected",
    }


def test_v1_schema_migration_clean_installed_wheel() -> None:
    import pytest

    selected = os.environ.get("AGENT_ASSURE_MIGRATION_INSTALLED_PYTHON")
    if selected is None:
        pytest.skip("requires an independently supplied clean installed-wheel runtime")
    python = Path(selected).resolve(strict=True)
    checkout = Path(__file__).parents[2].resolve(strict=True)
    assert not python.is_relative_to(checkout)
    result = subprocess.run(
        [str(python), "-I", str(Path(__file__).resolve()), str(checkout)],
        cwd=python.parent,
        capture_output=True,
        check=True,
        timeout=120,
    )
    assert len(result.stdout) <= 64 * 1024
    assert json.loads(result.stdout)["status"] == "passed"


if __name__ == "__main__":
    assert len(sys.argv) == 2
    print(json.dumps(installed_probe(Path(sys.argv[1])), sort_keys=True))
