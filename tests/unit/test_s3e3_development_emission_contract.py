"""Exercise the adopted development producer boundary without relabeling provenance.

Historical final/RC operational tests remain separate from these checks.  Every
call below uses the actual imported development package, never a patched
version, and verifies that the unavailable writer fails before reading inputs.
"""

from __future__ import annotations

from collections.abc import Mapping
from importlib.metadata import version
from pathlib import Path
from typing import cast

import pytest
from typer.testing import CliRunner

from agent_assure import __version__
from agent_assure.cli.main import app
from agent_assure.external_pilot_kit import (
    _capture_external_pilot_into_directory,
    capture_external_pilot,
)
from agent_assure.mutation.campaign import execute_mutation_campaign
from agent_assure.mutation.execution import (
    _built_in_evaluator_binding,
    build_evidence_descriptor,
    execute_mutation,
)
from agent_assure.onboarding.controls_mutation import (
    DiagnosticStatus,
    DoctorCode,
    diagnose_controls_mutate,
    scaffold_controls_mutation,
)
from agent_assure.onboarding.controls_mutation_scaffold import expected_scaffold_files
from agent_assure.rag.sensitivity import execute_sensitivity_experiment
from agent_assure.reporting.mutation import _require_generation_writer_support
from agent_assure.reporting.mutation_namespace import GenerationNamespace
from agent_assure.schema.common import (
    LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE,
    LegacyEmissionUnsupportedError,
)
from agent_assure.schema.mutation import RFC8785_SAFE_INTEGER_MAX, AssuranceMutationResult
from agent_assure.schema.sensitivity import EvidenceSensitivityExpectedRelation
from agent_assure.schema.suite import CompiledSuite
from agent_assure.schema.v1_package_identity import PREVIEW_PACKAGE_VERSIONS
from agent_assure.study.readiness import assess_empirical_readiness

REASON = "LEGACY_EMISSION_UNSUPPORTED_FOR_DEVELOPMENT_PACKAGE"


@pytest.fixture(autouse=True)
def _actual_development_package() -> None:
    assert version("agent-assure") == __version__ == LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE
    assert __version__ in PREVIEW_PACKAGE_VERSIONS


def _reason(operation: str) -> str:
    return f"{REASON}: {operation} cannot emit its legacy release-versioned artifact"


def test_unavailable_mutation_producers_reject_before_accessing_inputs() -> None:
    # Deliberately inaccessible inputs establish guard precedence, not a
    # weakened validity rule for the historical mutation operation.
    suite = cast(CompiledSuite, object())
    payload = cast(Mapping[str, object], object())
    result = cast(AssuranceMutationResult, object())
    with pytest.raises(LegacyEmissionUnsupportedError, match=_reason("execute_mutation")):
        execute_mutation(suite, payload, operator_id="unreached", seed=0, generated_at="unreached")
    with pytest.raises(LegacyEmissionUnsupportedError, match=_reason("execute_mutation_campaign")):
        execute_mutation_campaign(suite, payload, seed=0, generated_at="unreached")
    with pytest.raises(
        LegacyEmissionUnsupportedError, match=_reason("_built_in_evaluator_binding")
    ):
        _built_in_evaluator_binding()
    with pytest.raises(LegacyEmissionUnsupportedError, match=_reason("build_evidence_descriptor")):
        build_evidence_descriptor(result, suite_digest="unreached", generated_at="unreached")


@pytest.mark.parametrize("seed", (-1, RFC8785_SAFE_INTEGER_MAX + 1))
def test_development_mutation_guard_precedes_legacy_seed_validation(seed: int) -> None:
    # Invalid numeric inputs do not open the unsupported legacy producer.
    # The original historical producer still enforces its numeric domain.
    suite = cast(CompiledSuite, object())
    payload = cast(Mapping[str, object], object())
    with pytest.raises(LegacyEmissionUnsupportedError, match=_reason("execute_mutation")):
        execute_mutation(
            suite, payload, operator_id="unreached", seed=seed, generated_at="unreached"
        )


def test_unavailable_sensitivity_and_pilot_producers_do_not_read_or_create_paths(
    tmp_path: Path,
) -> None:
    absent = tmp_path / "absent"
    with pytest.raises(
        LegacyEmissionUnsupportedError, match=_reason("execute_sensitivity_experiment")
    ):
        execute_sensitivity_experiment(
            suite_path=absent,
            baseline_corpus_dir=absent,
            counterfactual_corpus_dir=absent,
            knowledge_contract_path=absent,
            expected_relation=EvidenceSensitivityExpectedRelation.decision_flip,
        )
    for producer, operation in (
        (capture_external_pilot, "capture_external_pilot"),
        (_capture_external_pilot_into_directory, "_capture_external_pilot_into_directory"),
    ):
        with pytest.raises(LegacyEmissionUnsupportedError, match=_reason(operation)):
            producer(
                capture_root=absent,
                participant_repository_root=absent,
                participant_input_repository_path="unreached",
                participant_input_template=absent,
                wheel_path=absent,
                source_revision="unreached",
                participant_pseudonym="synthetic",
                temporary_storage_consent_granted=False,
                non_maintainer_control_attested=False,
            )
    assert not tuple(tmp_path.iterdir())


def test_scaffold_and_doctor_fail_closed_without_any_filesystem_effect(tmp_path: Path) -> None:
    destination = tmp_path / "uncreated"
    with pytest.raises(LegacyEmissionUnsupportedError, match=_reason("expected_scaffold_files")):
        expected_scaffold_files()
    with pytest.raises(LegacyEmissionUnsupportedError, match=_reason("expected_scaffold_files")):
        scaffold_controls_mutation(destination)
    report = diagnose_controls_mutate(destination / "config.yaml")
    assert not report.ready and report.exit_code == 2
    failures = [d for d in report.diagnostics if d.status is DiagnosticStatus.failed]
    assert len(failures) == 1
    assert failures[0].code == DoctorCode.PACKAGE_VERSION and REASON in failures[0].message
    assert all(
        d.status is DiagnosticStatus.skipped for d in report.diagnostics if d not in failures
    )
    runner = CliRunner()
    init = runner.invoke(app, ["init", "controls-mutation", "--out-dir", str(destination)])
    doctor = runner.invoke(
        app, ["doctor", "controls-mutate", "--config", str(destination / "config.yaml")]
    )
    assert init.exit_code == doctor.exit_code == 2
    assert REASON in init.output and REASON in doctor.output
    assert not tuple(tmp_path.iterdir())


@pytest.mark.parametrize(
    ("namespace", "operation"),
    [
        ("single", "write_mutation_artifacts"),
        ("campaign", "write_mutation_campaign_artifacts"),
    ],
)
def test_unavailable_generation_writers_leave_destination_untouched(
    tmp_path: Path, namespace: GenerationNamespace, operation: str
) -> None:
    destination = tmp_path / "uncreated"
    with pytest.raises(LegacyEmissionUnsupportedError, match=_reason(operation)):
        _require_generation_writer_support(destination, namespace=namespace, operation=operation)
    assert not tuple(tmp_path.iterdir())


def test_empirical_readiness_refuses_to_infer_a_release_line_from_development_package() -> None:
    with pytest.raises(LegacyEmissionUnsupportedError, match=_reason("assess_empirical_readiness")):
        assess_empirical_readiness(None, None)
