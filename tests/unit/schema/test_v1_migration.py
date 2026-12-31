from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema import v1_migration as migration
from agent_assure.schema.v1_compatibility import (
    CompatibilityDecision,
    CompatibilityKey,
    assess_compatibility,
    load_compatibility_matrix,
)

ROOT = Path(__file__).parents[3]
SEED = ROOT / "tests/fixtures/v1/schema/schema-002-case.json"
REVIEW_FIXTURE = ROOT / "tests/fixtures/v1/schema/wave2/historical-migration-cases.json"
MATRIX = ROOT / "schemas/v1.0.0rc1/compatibility-matrix.json"
RUN = ROOT / "tests/fixtures/run_record.json"
REPORT = ROOT / "tests/golden/reports/evidence-sensitivity-responsive.v0.6.4.json"
MATRIX_DIGEST = "sha256:871646cd5e417b21bcd811610c3c4d69d5a1f5e669ab2e69c8f9632e7600aff0"
D = "sha256:" + "a" * 64


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def source(
    raw: bytes, *, producer: str = "0.3.0", writer: str = "0.2.0", kind: str = "agent-run-record"
) -> migration.HistoricalSourceReference:
    return migration.HistoricalSourceReference(
        source_digest=digest(raw),
        producer_package_version=producer,
        writer_schema_version=writer,
        artifact_kind=kind,
        expected_matrix_digest=MATRIX_DIGEST,
    )


@pytest.fixture
def matrix_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    """Structural unit test adapter for the pinned development compatibility matrix."""
    monkeypatch.setattr(migration.agent_assure, "__version__", "1.0.0a3.dev0")
    raw = MATRIX.read_bytes()
    assert digest(raw) == MATRIX_DIGEST
    matrix = load_compatibility_matrix(raw)

    def inspect(
        *,
        producer_package_version: str,
        writer_schema_version: str,
        artifact_kind: str,
        expected_matrix_digest: str,
    ) -> CompatibilityDecision:
        assert expected_matrix_digest == MATRIX_DIGEST
        key = CompatibilityKey(
            producer_package_version=producer_package_version,
            writer_schema_version=writer_schema_version,
            artifact_kind=artifact_kind,
            reader_package_version="1.0.0a3.dev0",
        )
        cell = matrix.lookup(key)
        path = ROOT / "schemas" / (f"v{writer_schema_version}") / f"{artifact_kind}.schema.json"
        return assess_compatibility(
            matrix,
            key,
            schema_resource=path.read_bytes() if path.is_file() else None,
            available_semantic_replays=frozenset()
            if cell is None or cell.semantic_replay_identity is None
            else frozenset({cell.semantic_replay_identity}),
        )

    monkeypatch.setattr(migration, "inspect_installed_reader_compatibility", inspect)


def test_schema_002_exact_retained_seed_executes() -> None:
    seed = json.loads(SEED.read_bytes())
    reviewed = json.loads(REVIEW_FIXTURE.read_bytes())
    assert reviewed["schema_002_seed_sha256"] == digest(SEED.read_bytes())
    assert len(reviewed["case_expectations"]) == 10
    raw = canonical_bytes(seed["available_facts"])
    attempt = migration.TransportMigrationAttempt.model_validate(seed["migration_attempt"])
    output = migration.inspect_transport_migration(
        raw, expected_source_digest=digest(raw), attempt=attempt
    )
    target = json.loads(output.target_projection)
    invented = [
        name
        for name in ("authoritative_source_sequence", "happens_before", "producer_terminal_count")
        if target[name]
    ]
    assert {
        "authorization_semantics_eligible": output.binding.authorization_semantics_eligible,
        "invented_facts": invented,
        "reader_disposition": output.binding.reader_disposition,
        "reason": output.binding.reason,
        "source_digest_preserved": output.binding.source_digest == digest(raw)
        and output.original_bytes == raw,
        "transport_ordinal_preserved": target["transport_ordinal"]
        == seed["available_facts"]["transport_ordinal"],
    } == seed["expected"]
    assert target["basis"] == "transport_only"
    assert output.binding.registered_matrix_migration is False
    assert output.binding.target_schema_digest == digest(
        canonical_bytes(migration.TransportInspectionProjection.model_json_schema())
    )
    migration.verify_transport_inspection(
        output, raw=raw, expected_source_digest=digest(raw), attempt=attempt
    )


@pytest.mark.parametrize(
    "attempt_changes",
    [
        {"declare_terminal_closure": True},
        {"derive_authoritative_sequence_from_transport": True},
        {"target_reader_disposition": "semantic_replay_and_authorization_eligible"},
    ],
)
def test_any_invented_fact_attempt_fails_closed(attempt_changes: dict[str, Any]) -> None:
    facts = json.loads(SEED.read_bytes())["available_facts"]
    raw = canonical_bytes(facts)
    approved = migration.TransportMigrationAttempt(
        declare_terminal_closure=False,
        derive_authoritative_sequence_from_transport=False,
        target_reader_disposition="shape_and_integrity_only",
    )
    result = migration.inspect_transport_migration(
        raw, expected_source_digest=digest(raw), attempt=approved
    )
    bad_attempt = migration.TransportMigrationAttempt.model_validate(
        approved.model_dump() | attempt_changes
    )
    rejected = migration.inspect_transport_migration(
        raw, expected_source_digest=digest(raw), attempt=bad_attempt
    )
    assert (
        result.binding.reason is None
        and rejected.binding.reason == migration.MIGRATION_INVENTED_SEMANTICS_REJECTED
    )
    assert rejected.target_projection == result.target_projection
    assert rejected.binding.authorization_semantics_eligible is False


def test_origin_exact_bytes_not_equivalent_json_or_embedded_digest() -> None:
    raw = RUN.read_bytes()
    changed = raw + b" "
    assert json.loads(raw) == json.loads(changed)
    with pytest.raises(ValueError, match="exact-file digest"):
        migration.inspect_historical_migration(
            changed, source=source(raw), recipe="preserve-original/v1"
        )
    before = (
        ROOT / "tests/golden/compiled_suites/prior_auth_synthetic.v0.5.0.compiled.json"
    ).read_bytes()
    after = (
        ROOT / "tests/golden/compiled_suites/prior_auth_synthetic.v0.6.3.compiled.json"
    ).read_bytes()
    with pytest.raises(ValueError, match="exact-file digest"):
        migration.inspect_historical_migration(
            after,
            source=source(before, producer="0.5.0", writer="0.5.0", kind="compiled-suite"),
            recipe="preserve-original/v1",
        )


def test_exact_historical_binding_and_no_backfill(matrix_adapter: None) -> None:
    raw = RUN.read_bytes()
    reference = source(raw)
    output = migration.inspect_historical_migration(
        raw, source=reference, recipe="preserve-original/v1"
    )
    assert output.original_bytes == raw
    assert output.binding.source_digest == digest(raw)
    assert output.binding.losses == () and output.binding.loss_classification is None
    target = json.loads(output.target_projection)
    assert target["source"]["producer_package_version"] == "0.3.0"
    assert target["source"]["writer_schema_version"] == "0.2.0"
    assert target["retained_representation"] == "exact_original_bytes"
    assert target["historical_privacy_profile_inferred"] is False
    assert target["authorization_semantics_eligible"] is False
    assert "privacy_profile" not in target
    assert output.binding.target_schema_digest == digest(
        canonical_bytes(migration.HistoricalInspectionProjection.model_json_schema())
    )
    migration.verify_historical_inspection(
        output, raw=raw, source=reference, recipe="preserve-original/v1"
    )
    with pytest.raises(ValueError, match="trusted kind and writer"):
        migration.inspect_historical_migration(
            raw, source=source(raw, writer="0.3.0"), recipe="preserve-original/v1"
        )
    with pytest.raises(ValueError, match="SCHEMA_COMPATIBILITY_CELL_ABSENT"):
        migration.inspect_historical_migration(
            raw, source=source(raw, producer="0.1.0"), recipe="preserve-original/v1"
        )
    with pytest.raises(ValueError, match="unsupported inspection recipe"):
        migration.inspect_historical_migration(raw, source=reference, recipe="invent-authority/v1")  # type: ignore[arg-type]


def test_historical_pass_retained_without_support_or_authority(matrix_adapter: None) -> None:
    raw = REPORT.read_bytes()
    reference = source(raw, producer="0.6.4", writer="0.6.4", kind="evidence-sensitivity-report")
    output = migration.inspect_historical_migration(
        raw, source=reference, recipe="preserve-original/v1"
    )
    assert output.original_bytes == raw
    assert output.binding.authorization_effect == "none"
    assert output.binding.reader_disposition == "shape_and_integrity_only"
    assert not output.binding.authorization_semantics_eligible
    target = json.loads(output.target_projection)
    assert not {"signature", "state", "gate_effect", "support", "eligible"} & set(target)
    with pytest.raises(
        ValueError, match=migration.MIGRATION_LOSSY_AUTHORIZATION_DOWNGRADE_REJECTED
    ):
        migration.inspect_historical_migration(raw, source=reference, recipe="metadata-only/v1")


def test_loss_requires_verifier_owned_exact_classification(matrix_adapter: None) -> None:
    raw = RUN.read_bytes()
    reference = source(raw)
    # This fixture has human-review and approval facts. Its kind alone is not
    # reliable evidence of a nonauthorization status.
    with pytest.raises(
        ValueError, match=migration.MIGRATION_LOSSY_AUTHORIZATION_DOWNGRADE_REJECTED
    ):
        migration.inspect_historical_migration(raw, source=reference, recipe="metadata-only/v1")

    def lookup(
        ref: migration.HistoricalSourceReference, disposition: migration.CompatibilityDisposition
    ) -> migration.LossClassification | None:
        assert ref == reference
        # Synthetic finite policy fixture: not an independently qualified verifier.
        return migration.LossClassification(
            source=reference,
            source_reader_disposition=disposition,
            classification="nonauthorization",
            policy_digest=D,
            verification_evidence_digest=D,
        )

    output = migration.inspect_historical_migration(
        raw, source=reference, recipe="metadata-only/v1", loss_classifier=lookup
    )
    assert output.original_bytes == raw and output.binding.loss_classification is not None
    expected_losses = sorted(set(json.loads(raw)) - {"artifact_kind", "schema_version"})
    assert [loss.field for loss in output.binding.losses] == expected_losses
    assert not output.binding.authorization_semantics_eligible
    assert json.loads(output.target_projection)["retained_representation"] == "metadata_only"
    migration.verify_historical_inspection(
        output, raw=raw, source=reference, recipe="metadata-only/v1", loss_classifier=lookup
    )
    for classification in ("authorization_bearing", "unknown"):

        def denied(
            ref: migration.HistoricalSourceReference,
            disposition: migration.CompatibilityDisposition,
            selected: str = classification,
        ) -> migration.LossClassification | None:
            return migration.LossClassification.model_validate(
                {
                    "source": ref,
                    "source_reader_disposition": disposition,
                    "classification": selected,
                    "policy_digest": D,
                    "verification_evidence_digest": D,
                }
            )

        with pytest.raises(
            ValueError, match=migration.MIGRATION_LOSSY_AUTHORIZATION_DOWNGRADE_REJECTED
        ):
            migration.inspect_historical_migration(
                raw, source=reference, recipe="metadata-only/v1", loss_classifier=denied
            )
    with pytest.raises(
        ValueError, match=migration.MIGRATION_LOSSY_AUTHORIZATION_DOWNGRADE_REJECTED
    ):
        migration.inspect_historical_migration(
            raw, source=reference, recipe="metadata-only/v1", loss_classifier=lambda _r, _d: True
        )  # type: ignore[arg-type,return-value]
    with pytest.raises(
        ValueError, match=migration.MIGRATION_LOSSY_AUTHORIZATION_DOWNGRADE_REJECTED
    ):
        migration.inspect_historical_migration(
            raw,
            source=reference,
            recipe="metadata-only/v1",
            loss_classifier=lambda _r, d: migration.LossClassification(
                source=source(raw + b" "),
                source_reader_disposition=d,
                classification="nonauthorization",
                policy_digest=D,
                verification_evidence_digest=D,
            ),
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("migration_identity", "different/v1"),
        ("target_schema_digest", D),
        ("target_projection_digest", D),
        ("applied_defaults", ()),
        (
            "losses",
            (
                migration.MigrationLoss(
                    field="fake", reason="omitted_from_metadata_target_original_retained"
                ),
            ),
        ),
        ("source_identity", D),
    ],
)
def test_recompute_rejects_any_derivation_substitution(
    matrix_adapter: None, field: str, value: object
) -> None:
    raw = RUN.read_bytes()
    reference = source(raw)
    output = migration.inspect_historical_migration(
        raw, source=reference, recipe="preserve-original/v1"
    )
    altered = replace(output, binding=output.binding.model_copy(update={field: value}))
    assert altered.derived_identity != output.derived_identity
    with pytest.raises(ValueError, match="derived inspection differs"):
        migration.verify_historical_inspection(
            altered, raw=raw, source=reference, recipe="preserve-original/v1"
        )
    with pytest.raises(ValueError, match="derived inspection differs"):
        migration.verify_historical_inspection(
            replace(output, target_projection=output.target_projection + b" "),
            raw=raw,
            source=reference,
            recipe="preserve-original/v1",
        )


def test_archival_contradictory_pass_is_shape_only(matrix_adapter: None) -> None:
    raw = canonical_bytes(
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
    output = migration.inspect_historical_migration(
        raw,
        source=source(raw, producer="0.4.4", writer="0.4.3", kind="evaluation-summary"),
        recipe="preserve-original/v1",
    )
    assert (
        json.loads(output.target_projection)["source_reader_disposition"]
        == "shape_and_integrity_only"
    )
    assert output.binding.authorization_effect == "none" and output.original_bytes == raw


def test_malformed_noncanonical_or_oversize_inputs_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempt = migration.TransportMigrationAttempt(
        declare_terminal_closure=False,
        derive_authoritative_sequence_from_transport=False,
        target_reader_disposition="shape_and_integrity_only",
    )
    raw = b'{"transport_ordinal":17,"transport_ordinal":18}'
    with pytest.raises(ValueError, match="duplicate"):
        migration.inspect_transport_migration(
            raw, expected_source_digest=digest(raw), attempt=attempt
        )
    raw = canonical_bytes(
        json.loads(SEED.read_bytes())["available_facts"] | {"transport_ordinal": True}
    )
    with pytest.raises(ValidationError):
        migration.inspect_transport_migration(
            raw, expected_source_digest=digest(raw), attempt=attempt
        )
    monkeypatch.setattr(migration, "MAX_MIGRATION_BYTES", 1)
    with pytest.raises(ValueError, match="byte bound"):
        migration.inspect_transport_migration(
            raw, expected_source_digest=digest(raw), attempt=attempt
        )


def test_parsed_tree_preflight_blocks_path_amplification_before_legacy_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A compact raw source can create very many replicas of a long ancestor
    # diagnostic path. Fail before the accepted legacy walker creates them.
    raw = canonical_bytes({"x" * 5_000: [0] * 500})
    assert len(raw) < 8_000

    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("legacy diagnostic path walker was reached")

    monkeypatch.setattr(migration, "validate_rfc8785_safe_integers", forbidden)
    with pytest.raises(ValueError, match="diagnostic path byte bound"):
        migration._read_original(raw, digest(raw))


@pytest.mark.parametrize(
    "constant,value,payload,message",
    [
        ("MAX_MIGRATION_TREE_NODES", 3, {"a": 1, "b": 2}, "node bound"),
        ("MAX_MIGRATION_TREE_DEPTH", 1, {"a": [0]}, "depth bound"),
        ("MAX_MIGRATION_COLLECTION", 2, {"a": [0, 1, 2]}, "collection bound"),
        ("MAX_MIGRATION_TEXT_BYTES", 3, {"abc": "d"}, "text byte bound"),
    ],
)
def test_parsed_tree_independent_resource_caps(
    monkeypatch: pytest.MonkeyPatch,
    constant: str,
    value: int,
    payload: dict[str, Any],
    message: str,
) -> None:
    monkeypatch.setattr(migration, constant, value)
    raw = canonical_bytes(payload)
    with pytest.raises(ValueError, match=message):
        migration._read_original(raw, digest(raw))


def test_legacy_tree_preflight_preserves_finite_floats_and_refuses_surrogates() -> None:
    raw = canonical_bytes({"number": 0.125, "nested": [-0.5, True, None, "é"]})
    assert migration._read_original(raw, digest(raw)) == json.loads(raw)
    invalid = b'{"abc":"\\ud800"}'
    with pytest.raises(ValueError, match="Unicode scalar values"):
        migration._read_original(invalid, digest(invalid))
