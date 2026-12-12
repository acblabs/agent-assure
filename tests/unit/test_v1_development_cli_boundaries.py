"""Fail-closed CLI and local inspection contracts available to the dev wheel.

These tests exercise parameter checks before any legacy writer or network
operation is invoked. All local inputs are synthetic and confined to tmp_path.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import typer
from pydantic import ValidationError
from typer.testing import CliRunner

from agent_assure.cli import ci_cmd, demo_cmd, diff_cmd, otel_cmd, study_cmd
from agent_assure.cli._publication import (
    ensure_finalize_paths,
    ensure_output_does_not_alias_inputs,
)
from agent_assure.cli.main import app


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"output_format": "yaml"}, "--format must be text or json"),
        (
            {"fail_on_not_evaluated": True, "allow_not_evaluated": True},
            "--fail-on-not-evaluated cannot be combined",
        ),
        (
            {"allow_missing_efficacy_for_migration": True, "require_efficacy": True},
            "--allow-missing-efficacy-for-migration cannot be combined",
        ),
        ({"release_profile": True}, "--release-profile is only valid with ci gate"),
        ({"require_efficacy": True}, "--require-efficacy is only valid with ci gate"),
        (
            {"require_evidence_sensitivity": True},
            "--require-evidence-sensitivity is only valid with ci gate",
        ),
        (
            {"require_stochastic_evidence_sensitivity": True},
            "--require-stochastic-evidence-sensitivity is only valid with ci gate",
        ),
        (
            {"allow_sensitivity_non_verdict": True},
            "--allow-sensitivity-non-verdict is only valid with ci gate",
        ),
        (
            {"allow_legacy_unbound_comparison": True},
            "--allow-legacy-unbound-comparison is only valid with ci gate",
        ),
        ({}, "ci requires CANDIDATE_RUNSET"),
    ],
)
def test_ci_candidate_mode_rejects_invalid_or_gate_only_options(
    options: dict[str, object], message: str
) -> None:
    with pytest.raises(typer.BadParameter, match=message):
        ci_cmd.ci(args=[], **options)


def test_ci_candidate_mode_rejects_gate_only_paths(tmp_path: Path) -> None:
    policy = tmp_path / "profile.json"
    policy.write_text("{}", encoding="utf-8")
    with pytest.raises(typer.BadParameter, match="--efficacy-policy is only valid with ci gate"):
        ci_cmd.ci(args=[], efficacy_policy=policy)
    with pytest.raises(typer.BadParameter, match="--artifact-root is only valid with ci gate"):
        ci_cmd.ci(args=[], artifact_root=tmp_path)


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"strict_efficacy": False}, "--allow-advisory-efficacy"),
        ({"allow_sensitivity_non_verdict": True}, "--allow-sensitivity-non-verdict"),
        ({"allow_legacy_unbound_comparison": True}, "--allow-legacy-unbound-comparison"),
        ({"allow_not_evaluated": True}, "--allow-not-evaluated"),
        ({"allow_missing_efficacy_for_migration": True}, "--allow-missing-efficacy-for-migration"),
    ],
)
def test_ci_release_profile_rejects_advisory_or_migration_options(
    tmp_path: Path, options: dict[str, object], message: str
) -> None:
    policy = tmp_path / "policy.json"
    policy.write_text("{}", encoding="utf-8")
    before = policy.read_bytes()
    with pytest.raises(typer.BadParameter, match=message):
        ci_cmd.ci(args=["gate"], release_profile=True, efficacy_policy=policy, **options)
    assert policy.read_bytes() == before


def test_ci_release_profile_requires_verifier_policy_and_gate_artifact(tmp_path: Path) -> None:
    with pytest.raises(typer.BadParameter, match="--release-profile requires --efficacy-policy"):
        ci_cmd.ci(args=["gate"], release_profile=True)
    with pytest.raises(typer.BadParameter, match="ci gate requires SUMMARY_OR_PACKET_JSON"):
        ci_cmd.ci(args=["gate"])
    policy = tmp_path / "policy.json"
    policy.write_text("{}", encoding="utf-8")
    with pytest.raises(typer.BadParameter, match="ci gate requires SUMMARY_OR_PACKET_JSON"):
        ci_cmd.ci(args=["gate"], release_profile=True, efficacy_policy=policy)


def test_ci_nonexistent_candidate_reports_bounded_invalid_json_and_performs_no_write(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    suite = tmp_path / "suite.json"
    suite.write_text("{}", encoding="utf-8")
    candidate = tmp_path / "missing.json"
    out = tmp_path / "output"
    with pytest.raises(typer.BadParameter, match="candidate runset does not exist"):
        ci_cmd.ci(args=[str(candidate)], suite=suite, out_dir=out)
    with pytest.raises(typer.Exit) as exc_info:
        ci_cmd.ci(args=[str(candidate)], suite=suite, out_dir=out, output_format="json")
    assert exc_info.value.exit_code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["exit_code"] == 2
    assert payload["outcome"] == "invalid"
    assert "candidate runset does not exist" in payload["message"]
    assert not out.exists()
    assert suite.read_text(encoding="utf-8") == "{}"


def test_ci_gate_cli_nonexistent_artifact_returns_json_invalid(tmp_path: Path) -> None:
    missing = tmp_path / "missing.json"
    result = CliRunner().invoke(app, ["ci", "gate", str(missing), "--format", "json"])
    assert result.exit_code == 2, result.output
    payload = json.loads(result.output)
    assert payload["exit_code"] == 2
    assert payload["outcome"] == "invalid"
    assert "artifact does not exist" in payload["message"]
    assert not missing.exists()
    with pytest.raises(typer.BadParameter, match="artifact does not exist"):
        ci_cmd.ci(args=["gate", str(missing)])


def test_ci_gate_validates_explicit_artifact_root_before_parsing_artifact(tmp_path: Path) -> None:
    artifact = tmp_path / "input.json"
    artifact.write_text("{}", encoding="utf-8")
    with pytest.raises(typer.BadParameter, match="--artifact-root does not exist"):
        ci_cmd.ci(args=["gate", str(artifact)], artifact_root=tmp_path / "missing")
    with pytest.raises(typer.BadParameter, match="--artifact-root must be a directory"):
        ci_cmd.ci(args=["gate", str(artifact)], artifact_root=artifact)
    assert artifact.read_text(encoding="utf-8") == "{}"


@pytest.mark.parametrize("value", ["", "Name", "=reference", "Name="])
def test_otel_header_reference_rejects_missing_components(value: str) -> None:
    with pytest.raises(ValueError, match="references must use NAME=REFERENCE syntax"):
        otel_cmd._parse_header_reference(value, source="file")


def test_otel_header_and_protocol_parser_has_no_network_side_effects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert otel_cmd._parse_header_reference("Label=VALUE", source="environment") == (
        "Label",
        "VALUE",
    )
    assert otel_cmd._parse_protocol("console") == "console"
    assert otel_cmd._parse_protocol("otlp-http") == "otlp-http"
    with pytest.raises(ValueError, match="must be otlp-http or console"):
        otel_cmd._parse_protocol("ftp")
    monkeypatch.delenv("AGENT_ASSURE_SYNTHETIC_MISSING_HEADER", raising=False)
    with pytest.raises(ValueError, match="environment variable is not set"):
        otel_cmd._load_headers(["Label=AGENT_ASSURE_SYNTHETIC_MISSING_HEADER"], [])


@pytest.mark.parametrize(
    ("content", "message"),
    [("[]", "artifact JSON root must be an object"), ("{}", "artifact_kind must be")],
)
def test_otel_export_reader_rejects_unsupported_shape_without_export(
    tmp_path: Path, content: str, message: str
) -> None:
    source = tmp_path / "input.json"
    source.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        otel_cmd._span_plans_from_path(source)
    assert source.read_text(encoding="utf-8") == content


def test_otel_preview_refuses_output_alias_before_reading(tmp_path: Path) -> None:
    source = tmp_path / "record.json"
    source.write_text("{}", encoding="utf-8")
    with pytest.raises(typer.BadParameter, match="input aliases an owned output path"):
        otel_cmd.preview(source, out=source)
    assert source.read_text(encoding="utf-8") == "{}"


@pytest.mark.parametrize(
    "command",
    [
        demo_cmd.assure_the_assurance,
        demo_cmd.flagship,
        demo_cmd.evidence_sensitivity,
        demo_cmd.rag,
        demo_cmd.measurement_cases,
    ],
)
def test_demo_invalid_format_refuses_to_create_output(tmp_path: Path, command: object) -> None:
    out = tmp_path / "demo"
    with pytest.raises(typer.BadParameter, match="--format must be text or json"):
        assert callable(command)
        command(out=out, clean=False, output_format="unsupported")
    assert not out.exists()


def test_demo_failure_payload_omits_output_directory_and_uses_failure_status(
    tmp_path: Path,
) -> None:
    assert demo_cmd._failure_payload("example", tmp_path, OSError("arbitrary")) == {
        "demo": "example",
        "status": "failure",
        "error": "demo filesystem operation failed",
        "out": "<output-directory>",
    }
    payload = demo_cmd._failure_payload(
        "example", tmp_path, ValueError(f"Unable to inspect {tmp_path}")
    )
    assert payload["status"] == "failure"
    assert payload["out"] == "<output-directory>"
    assert str(tmp_path) not in str(payload["error"])
    assert demo_cmd._strict_exit_code({"underlying_exit_code": 2}) == 2
    assert demo_cmd._strict_exit_code({"underlying_exit_code": "0"}) == 1


def test_evidence_diff_optional_paths_have_bounded_display_names(tmp_path: Path) -> None:
    root = tmp_path / "output"
    paths = diff_cmd._artifact_paths(
        baseline=root / "baseline.json",
        candidate=root / "candidate.json",
        comparison=root / "comparison.json",
        packet=None,
        baseline_summary=None,
        candidate_summary=None,
        root=root,
    )
    assert paths == {
        "baseline run set": "baseline.json",
        "candidate run set": "candidate.json",
        "comparison summary": "comparison.json",
    }
    assert diff_cmd._safe_display_path(tmp_path / "external.json", root=root) == (
        "<absolute-path:external.json>"
    )
    assert diff_cmd._safe_display_path(Path("somewhere.json"), root=root) == "somewhere.json"
    with pytest.raises(typer.BadParameter, match="--baseline is required"):
        diff_cmd.render()


def test_finalize_preflight_rejects_non_json_duplicate_and_alias_paths(tmp_path: Path) -> None:
    source = tmp_path / "source.json"
    source.write_text("{}", encoding="utf-8")
    distinct = tmp_path / "distinct.json"
    with pytest.raises(ValueError, match="must use the .json suffix"):
        ensure_finalize_paths(
            inputs=(source,), outputs=(tmp_path / "bad.txt",), config_output_pairs=()
        )
    with pytest.raises(ValueError, match="must be distinct"):
        ensure_finalize_paths(
            inputs=(source,), outputs=(distinct, distinct), config_output_pairs=()
        )
    with pytest.raises(ValueError, match="aliases an authoring input"):
        ensure_finalize_paths(inputs=(source,), outputs=(source,), config_output_pairs=())
    ensure_finalize_paths(
        inputs=(source,), outputs=(distinct,), config_output_pairs=((source, distinct),)
    )
    assert source.read_text(encoding="utf-8") == "{}"
    assert not distinct.exists()


def test_output_preflight_rejects_unsafe_root_and_overlapping_input(tmp_path: Path) -> None:
    source = tmp_path / "source.json"
    source.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="must not be a filesystem root"):
        ensure_output_does_not_alias_inputs(out=Path(tmp_path.anchor), inputs=(source,))
    with pytest.raises(ValueError, match="aliases an input artifact"):
        ensure_output_does_not_alias_inputs(out=source, inputs=(source,))
    with pytest.raises(ValueError, match="overlaps an input run directory"):
        ensure_output_does_not_alias_inputs(
            out=tmp_path / "child", inputs=(), input_directories=(tmp_path,)
        )
    with pytest.raises(ValueError, match="cannot be safely resolved"):
        ensure_output_does_not_alias_inputs(out=tmp_path / "child", inputs=(tmp_path / "missing",))
    assert source.read_text(encoding="utf-8") == "{}"


def test_study_input_budget_rejects_overconsumption_without_changing_balance() -> None:
    budget = study_cmd._StudyInputByteBudget(remaining=8)
    assert budget.next_read_limit(16) == 8
    assert budget.next_read_limit(3) == 3
    for invalid in (-1, 9):
        with pytest.raises(ValueError, match="exceed the maximum aggregate size"):
            budget.consume_bytes(invalid)
        assert budget.remaining == 8
    budget.consume_bytes(8)
    assert budget.remaining == 0
    with pytest.raises(ValueError, match="exceed the maximum aggregate size"):
        budget.next_read_limit(1)


def test_study_descriptor_preserves_optional_absence_and_uniqueness() -> None:
    base = {
        "registration_record": "registration.json",
        "registration_review_receipt": "receipt.json",
    }
    a = {"condition_id": "a", "registered_protocol": "a.json", "source_run_directory": None}
    b = {"condition_id": "b", "registered_protocol": "b.json", "source_run_directory": "runs"}
    parsed = study_cmd._StudyEvidenceDescriptor.model_validate(
        {**base, "independence_audit_artifact": None, "conditions": [a, b]}
    )
    assert parsed.independence_audit_artifact is None
    assert parsed.conditions[0].source_run_directory is None
    assert parsed.conditions[1].source_run_directory == "runs"
    for conditions in ([a, a], [b, a]):
        with pytest.raises(ValidationError, match="conditions must be unique and sorted"):
            study_cmd._StudyEvidenceDescriptor.model_validate({**base, "conditions": conditions})


def test_study_protocol_path_mappings_fail_closed_on_missing_or_ambiguous_inputs(
    tmp_path: Path,
) -> None:
    path = tmp_path / "protocol.json"
    path.write_text("{}", encoding="utf-8")
    for values, message in (
        (None, "at least one"),
        (["invalid"], "must use CONDITION_ID=PATH"),
        ([f"a={path}", f"a={path}"], "condition IDs must be unique"),
        ([f"a={tmp_path / 'missing.json'}"], "path cannot be resolved"),
        ([f"a={tmp_path}"], "must identify a regular file"),
    ):
        with pytest.raises(ValueError, match=message):
            study_cmd._parse_condition_path_specs(values, label="inspection")
    assert study_cmd._parse_condition_path_specs([f"a={path}"], label="inspection") == {
        "a": path.resolve()
    }
