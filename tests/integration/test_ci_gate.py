from __future__ import annotations

import json
import subprocess
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest
from click import unstyle
from typer.testing import CliRunner

import agent_assure.ci as ci_module
from agent_assure import __version__
from agent_assure.artifact_io import file_sha256, unlink_file_if_exists
from agent_assure.authoring.compiler import compile_suite
from agent_assure.ci import run_ci
from agent_assure.cli.main import app
from agent_assure.evaluation.evaluator import evaluate_runset, runset_digest
from agent_assure.fixtures.loader import write_compiled_suite
from agent_assure.policies.base import GateProfile, Waiver
from agent_assure.privacy.detectors import PRIVACY_PROFILE_DIGEST, PRIVACY_PROFILE_ID
from agent_assure.reporting.graph import write_evidence_graph
from agent_assure.runner.fixture_runner import load_variant_config, run_suite, write_runset
from agent_assure.schema.common import (
    LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE,
    ComparisonClassification,
    GateState,
    Severity,
)
from agent_assure.schema.comparison import ComparisonSummary
from agent_assure.schema.environment import EnvironmentInfo
from agent_assure.schema.evaluation import EvaluationSummary
from agent_assure.schema.graph import AssuranceEvidenceGraph
from agent_assure.schema.packet import EvidencePacket, PacketArtifactDigest
from agent_assure.schema.release import ReleaseArtifact, ReleaseArtifactManifest
from tests.unit.schema.test_sensitivity_schema import _historical_sensitivity_report

RUNNER = CliRunner()
SUITE = Path("examples/prior_auth_synthetic/suite.yaml")
BASELINE = Path("examples/prior_auth_synthetic/variants/baseline.yaml")
EVIDENCE_CANDIDATE = Path(
    "examples/prior_auth_synthetic/variants/candidate_evidence_normalization.yaml"
)


def test_ci_refuses_a_filesystem_root_output_directory() -> None:
    filesystem_root = Path(Path.cwd().anchor)

    with pytest.raises(ValueError, match="filesystem root"):
        run_ci(
            Path("candidate.runset.json"),
            suite_path=Path("suite.compiled.json"),
            out_dir=filesystem_root,
        )


def test_ci_gate_passes_and_fails_evaluation_summaries(tmp_path: Path) -> None:
    passing = tmp_path / "pass.json"
    warning = tmp_path / "warn.json"
    failing = tmp_path / "fail.json"
    _write_json(
        passing,
        EvaluationSummary(
            artifact_kind="evaluation-summary",
            runset_id="baseline",
            runset_digest="a" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.pass_,
        ).model_dump(mode="json"),
    )
    _write_json(
        warning,
        EvaluationSummary(
            artifact_kind="evaluation-summary",
            runset_id="candidate",
            runset_digest="b" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.warn,
        ).model_dump(mode="json"),
    )
    _write_json(
        failing,
        EvaluationSummary(
            artifact_kind="evaluation-summary",
            runset_id="candidate",
            runset_digest="c" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.fail,
        ).model_dump(mode="json"),
    )

    assert RUNNER.invoke(app, ["ci", "gate", str(passing)]).exit_code == 0
    assert RUNNER.invoke(app, ["ci", "gate", str(warning)]).exit_code == 1
    assert RUNNER.invoke(app, ["ci", "gate", str(warning), "--fail-on-warn"]).exit_code == 1
    assert RUNNER.invoke(app, ["ci", "gate", str(failing)]).exit_code == 1


def test_direct_evaluation_gate_revalidates_model_copy_tampering() -> None:
    summary = EvaluationSummary(
        artifact_kind="evaluation-summary",
        runset_id="candidate",
        runset_digest="f" * 64,
        privacy_profile_id=PRIVACY_PROFILE_ID,
        privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
        state=GateState.pass_,
    )
    tampered = summary.model_copy(update={"runset_id": ""})

    decision = ci_module.gate_evaluation_summary(tampered)

    assert decision.exit_code == 2
    assert decision.outcome.value == "invalid"
    assert "failed trusted model revalidation" in decision.message


def test_programmatic_evaluation_gate_retains_advisory_warning_default() -> None:
    summary = EvaluationSummary(
        artifact_kind="evaluation-summary",
        runset_id="library-caller",
        runset_digest="d" * 64,
        privacy_profile_id=PRIVACY_PROFILE_ID,
        privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
        state=GateState.warn,
    )

    decision = ci_module.gate_evaluation_summary(summary)

    assert decision.exit_code == 0
    assert decision.outcome.value == "review"


def test_ci_gate_warning_stdout_is_blocking_by_default(
    tmp_path: Path,
) -> None:
    summary_path = tmp_path / "warn.json"
    _write_json(
        summary_path,
        EvaluationSummary(
            artifact_kind="evaluation-summary",
            runset_id="candidate",
            runset_digest="d" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.warn,
        ).model_dump(mode="json"),
    )

    result = RUNNER.invoke(app, ["ci", "gate", str(summary_path)])

    assert result.exit_code == 1, result.output
    assert result.output.strip() == "ci gate fail: evaluation-summary candidate state=warn"


@pytest.mark.parametrize(
    ("state", "expected_outcome", "expected_exit_code"),
    (
        (GateState.pass_, "pass", 0),
        (GateState.warn, "fail", 1),
    ),
)
def test_ci_gate_json_output_exposes_strict_default_outcome(
    tmp_path: Path,
    state: GateState,
    expected_outcome: str,
    expected_exit_code: int,
) -> None:
    summary_path = tmp_path / f"{state.value}.json"
    _write_json(
        summary_path,
        EvaluationSummary(
            artifact_kind="evaluation-summary",
            runset_id="machine-reader",
            runset_digest="e" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=state,
        ).model_dump(mode="json"),
    )

    result = RUNNER.invoke(
        app,
        ["ci", "gate", str(summary_path), "--format", "json"],
    )

    assert result.exit_code == expected_exit_code, result.output
    decision = json.loads(result.output)
    assert decision["envelope_version"] == "1.0.0"
    assert decision["outcome"] == expected_outcome
    assert decision["exit_code"] == expected_exit_code
    assert decision["artifact_kind"] == "evaluation-summary"
    assert decision["artifact_path"] == str(summary_path)
    assert decision["reason_code"] == (None if state is GateState.pass_ else "POLICY_FAILED")
    assert decision["efficacy_evidence"] == "not_applicable"
    assert decision["efficacy_verification"] == "not_requested"
    assert decision["efficacy_required"] is False
    assert decision["waiver_authorization"] == "not_applicable"


def test_ci_gate_not_evaluated_fails_closed_with_explicit_advisory_escape(
    tmp_path: Path,
) -> None:
    summary_path = tmp_path / "not-evaluated.json"
    _write_json(
        summary_path,
        EvaluationSummary(
            artifact_kind="evaluation-summary",
            runset_id="configured-control-not-evaluated",
            runset_digest="e" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.not_evaluated,
        ).model_dump(mode="json"),
    )

    blocked = RUNNER.invoke(
        app,
        ["ci", "gate", str(summary_path), "--format", "json"],
    )
    advisory = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(summary_path),
            "--allow-not-evaluated",
            "--format",
            "json",
        ],
    )

    assert blocked.exit_code == 1, blocked.output
    blocked_decision = json.loads(blocked.output)
    assert blocked_decision["outcome"] == "fail"
    assert blocked_decision["exit_code"] == 1
    assert "state=not_evaluated" in blocked_decision["message"]

    assert advisory.exit_code == 0, advisory.output
    advisory_decision = json.loads(advisory.output)
    assert advisory_decision["outcome"] == "not_evaluated"
    assert advisory_decision["exit_code"] == 0
    assert "state=not_evaluated" in advisory_decision["message"]


def test_ci_rejects_conflicting_not_evaluated_policy_options(tmp_path: Path) -> None:
    summary_path = tmp_path / "pass.json"
    _write_json(
        summary_path,
        EvaluationSummary(
            artifact_kind="evaluation-summary",
            runset_id="conflicting-options",
            runset_digest="f" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.pass_,
        ).model_dump(mode="json"),
    )

    result = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(summary_path),
            "--fail-on-not-evaluated",
            "--allow-not-evaluated",
        ],
    )

    assert result.exit_code == 2
    assert "cannot be combined" in result.output


def test_ci_gate_json_output_reports_invalid_artifact_load_structurally(
    tmp_path: Path,
) -> None:
    malformed = tmp_path / "malformed.json"
    malformed.write_text('{"artifact_kind":', encoding="utf-8", newline="\n")

    result = RUNNER.invoke(
        app,
        ["ci", "gate", str(malformed), "--format", "json"],
    )

    assert result.exit_code == 2, result.output
    decision = json.loads(result.output)
    assert decision["envelope_version"] == "1.0.0"
    assert decision["outcome"] == "invalid"
    assert decision["exit_code"] == 2
    assert decision["artifact_path"] == str(malformed)
    assert decision["efficacy_verification"] == "strict"
    assert decision["reason_code"] is None


def test_ci_gate_json_output_redacts_sensitive_artifact_paths(tmp_path: Path) -> None:
    secret = "sk-proj-" + ("a" * 32)
    secret_directory = tmp_path / secret
    secret_directory.mkdir()
    malformed = secret_directory / "malformed.json"
    malformed.write_text('{"artifact_kind":', encoding="utf-8", newline="\n")

    result = RUNNER.invoke(
        app,
        ["ci", "gate", str(malformed), "--format", "json"],
    )

    assert result.exit_code == 2, result.output
    assert secret not in result.output
    decision = json.loads(result.output)
    assert decision["envelope_version"] == "1.0.0"
    assert "[REDACTED]" in decision["artifact_path"]
    assert secret not in decision["message"]


def test_ci_gate_exits_two_for_invalid_comparison(tmp_path: Path) -> None:
    summary = ComparisonSummary(
        artifact_kind="comparison-summary",
        baseline_runset_id="baseline",
        candidate_runset_id="candidate",
        baseline_runset_digest="b" * 64,
        candidate_runset_digest="c" * 64,
        privacy_profile_id=PRIVACY_PROFILE_ID,
        privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
        classification=ComparisonClassification.invalid_comparison,
        fixture_equivalence_state=GateState.fail,
    )
    path = tmp_path / "comparison-summary.json"
    _write_json(path, summary.model_dump(mode="json"))

    result = RUNNER.invoke(app, ["ci", "gate", str(path)])

    assert result.exit_code == 2


def test_ci_gate_blocks_new_failure_even_when_candidate_state_is_warn(
    tmp_path: Path,
) -> None:
    summary = ComparisonSummary(
        artifact_kind="comparison-summary",
        baseline_runset_id="baseline",
        candidate_runset_id="waived-candidate",
        baseline_runset_digest="b" * 64,
        candidate_runset_digest="c" * 64,
        privacy_profile_id=PRIVACY_PROFILE_ID,
        privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
        classification=ComparisonClassification.new_failure,
        fixture_equivalence_state=GateState.pass_,
        baseline_state=GateState.pass_,
        candidate_state=GateState.warn,
        verdict_findings=("candidate waiver_id=reviewed-waiver status=matched",),
    )
    path = tmp_path / "waived-new-failure.json"
    _write_json(path, summary.model_dump(mode="json"))

    result = RUNNER.invoke(app, ["ci", "gate", str(path), "--format", "json"])

    assert result.exit_code == 1, result.output
    decision = json.loads(result.output)
    assert decision["outcome"] == "fail"
    assert decision["exit_code"] == 1
    assert "classification=new_failure" in decision["message"]
    assert "candidate_state=warn" in decision["message"]
    assert "disposition=blocking-new-failure" in decision["message"]


def test_ci_gate_rejects_archival_comparison_even_with_legacy_compatibility_option(
    tmp_path: Path,
) -> None:
    packet = _legacy_unbound_comparison_packet()
    path = tmp_path / "legacy-comparison-packet.json"
    _write_json(path, packet.model_dump(mode="json"))
    assert packet.comparison is not None
    comparison_path = tmp_path / "legacy-comparison.json"
    _write_json(comparison_path, packet.comparison.model_dump(mode="json"))

    rejected = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(path),
            "--allow-missing-efficacy-for-migration",
        ],
    )
    allowed = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(path),
            "--allow-legacy-unbound-comparison",
            "--allow-missing-efficacy-for-migration",
        ],
    )
    standalone_rejected = RUNNER.invoke(app, ["ci", "gate", str(comparison_path)])
    standalone_allowed = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(comparison_path),
            "--allow-legacy-unbound-comparison",
        ],
    )

    for result in (rejected, allowed, standalone_rejected, standalone_allowed):
        assert result.exit_code == 2, result.output


def test_legacy_unbound_comparison_option_is_rejected_outside_ci_gate() -> None:
    result = RUNNER.invoke(
        app,
        ["ci", "candidate.json", "--allow-legacy-unbound-comparison"],
    )

    assert result.exit_code == 2
    assert "--allow-legacy-unbound-comparison is only valid with ci gate" in unstyle(result.output)


def test_ci_gate_rejects_unused_legacy_unbound_comparison_override(tmp_path: Path) -> None:
    evaluation = EvaluationSummary(
        runset_id="bound-candidate",
        runset_digest="c" * 64,
        privacy_profile_id=PRIVACY_PROFILE_ID,
        privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
        state=GateState.pass_,
    )
    packet = EvidencePacket(
        packet_id="no-comparison",
        interpretation=("unused compatibility override regression",),
        evaluation=evaluation,
        artifact_digests=(PacketArtifactDigest(role="evaluation-summary", sha256="e" * 64),),
        limitations=("test fixture",),
    )
    comparison = ComparisonSummary(
        baseline_runset_id="baseline",
        candidate_runset_id=evaluation.runset_id,
        baseline_runset_digest="b" * 64,
        candidate_runset_digest=evaluation.runset_digest,
        privacy_profile_id=PRIVACY_PROFILE_ID,
        privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
        classification=ComparisonClassification.unchanged,
        fixture_equivalence_state=GateState.pass_,
        candidate_state=GateState.pass_,
    )
    packet_path = tmp_path / "no-comparison-packet.json"
    comparison_path = tmp_path / "bound-comparison.json"
    _write_json(packet_path, packet.model_dump(mode="json"))
    _write_json(comparison_path, comparison.model_dump(mode="json"))

    for path in (packet_path, comparison_path):
        result = RUNNER.invoke(
            app,
            ["ci", "gate", str(path), "--allow-legacy-unbound-comparison"],
        )
        assert result.exit_code == 2, result.output
        assert "has no legacy unbound comparison" in result.output
        assert "remove the unused compatibility override" in result.output


@pytest.mark.parametrize("root_kind", ("missing", "file"))
def test_ci_gate_json_structures_invalid_explicit_artifact_root(
    tmp_path: Path,
    root_kind: str,
) -> None:
    summary_path = tmp_path / "evaluation-summary.json"
    _write_json(
        summary_path,
        EvaluationSummary(
            runset_id="artifact-root-candidate",
            runset_digest="f" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.pass_,
        ).model_dump(mode="json"),
    )
    artifact_root = tmp_path / root_kind
    if root_kind == "file":
        artifact_root.write_text("not a directory\n", encoding="utf-8")

    result = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(summary_path),
            "--artifact-root",
            str(artifact_root),
            "--format",
            "json",
        ],
    )

    assert result.exit_code == 2, result.output
    decision = json.loads(result.output)
    assert decision["outcome"] == "invalid"
    assert decision["exit_code"] == 2
    assert decision["artifact_path"] == str(summary_path)
    expected = "does not exist" if root_kind == "missing" else "must be a directory"
    assert expected in decision["message"]


def test_ci_gate_rejects_artifact_root_for_non_packet(tmp_path: Path) -> None:
    summary_path = tmp_path / "evaluation-summary.json"
    artifact_root = tmp_path / "artifacts"
    artifact_root.mkdir()
    _write_json(
        summary_path,
        EvaluationSummary(
            runset_id="artifact-root-candidate",
            runset_digest="f" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.pass_,
        ).model_dump(mode="json"),
    )

    result = RUNNER.invoke(
        app,
        ["ci", "gate", str(summary_path), "--artifact-root", str(artifact_root)],
    )

    assert result.exit_code == 2, result.output
    assert "--artifact-root is only valid when gating an evidence packet" in unstyle(result.output)


def test_ci_gate_text_sanitizes_terminal_controls_but_json_preserves_values(
    tmp_path: Path,
) -> None:
    hostile_packet_id = "trusted-packet\nFORGED-DECISION\x1b[31m"
    packet = EvidencePacket(
        packet_id=hostile_packet_id,
        interpretation=("terminal output safety regression",),
        evaluation=EvaluationSummary(
            runset_id="candidate",
            runset_digest="f" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.pass_,
        ),
        artifact_digests=(PacketArtifactDigest(role="evaluation-summary", sha256="e" * 64),),
        limitations=("test fixture",),
    )
    path = tmp_path / "hostile-packet.json"
    _write_json(path, packet.model_dump(mode="json"))

    text_result = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(path),
            "--allow-missing-efficacy-for-migration",
        ],
    )
    json_result = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(path),
            "--format",
            "json",
            "--allow-missing-efficacy-for-migration",
        ],
    )

    assert text_result.exit_code == 0, text_result.output
    assert text_result.output.count("\n") == 1
    assert "\x1b" not in text_result.output
    assert "FORGED-DECISION" in text_result.output
    assert json_result.exit_code == 0, json_result.output
    payload = json.loads(json_result.output)
    assert hostile_packet_id in payload["message"]
    assert "\\n" in json_result.output
    assert "\\u001b" in json_result.output


def test_ci_gate_infers_packet_local_producer_root_inside_git(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    out = repo / "sensitivity-output"
    if __version__ == LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE:
        # Produce the supported packet from genuine historical input bytes;
        # preserve the packet-local root independently of the Git root.
        report = _historical_sensitivity_report("responsive")
        out.mkdir(parents=True)
        evaluation_path = out / "counterfactual-evaluation-summary.json"
        sensitivity_path = out / "evidence-sensitivity.json"
        _write_json(evaluation_path, report.counterfactual_evaluation.model_dump(mode="json"))
        _write_json(sensitivity_path, report.model_dump(mode="json"))
        produced = RUNNER.invoke(
            app,
            [
                "packet",
                "build",
                str(evaluation_path),
                "--evidence-sensitivity",
                str(sensitivity_path),
                "--out",
                str(out / "evidence-packet.json"),
                "--project-root",
                str(out),
            ],
        )
        assert produced.exit_code == 0, produced.output
        packet = EvidencePacket.model_validate_json((out / "evidence-packet.json").read_bytes())
        assert packet.release_manifest is not None
        evaluation_ref = next(
            artifact
            for artifact in packet.release_manifest.artifacts
            if artifact.role == "evaluation-summary"
        )
        assert evaluation_ref.path == evaluation_path.name
        assert not (repo / evaluation_ref.path).exists()
    else:
        example = Path("examples/evidence_sensitivity")
        produced = RUNNER.invoke(
            app,
            [
                "rag",
                "sensitivity",
                "--suite",
                str(example / "responsive_suite.yaml"),
                "--baseline-corpus",
                str(example / "corpora" / "policy_a"),
                "--counterfactual-corpus",
                str(example / "corpora" / "policy_b"),
                "--knowledge-contract",
                str(example / "knowledge-contract.yaml"),
                "--expected-relation",
                "decision_flip",
                "--out",
                str(out),
            ],
        )
    assert produced.exit_code == 0, produced.output
    _init_git_repo(repo)

    result = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(out / "evidence-packet.json"),
            "--allow-missing-efficacy-for-migration",
        ],
    )

    assert result.exit_code == 0, result.output


def test_ci_gate_falls_back_to_legacy_repo_relative_manifest_root(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    packet_path = repo / "packet-output" / "evidence-packet.json"
    _write_release_bound_packet(
        packet_path,
        manifest_relative_path="evidence/evaluation-summary.json",
        artifact_roots=(repo,),
    )
    _init_git_repo(repo)

    result = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(packet_path),
            "--allow-missing-efficacy-for-migration",
        ],
    )

    assert result.exit_code == 0, result.output


def test_ci_gate_rejects_ambiguous_inferred_roots_and_honors_explicit_root(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    packet_dir = repo / "packet-output"
    packet_path = packet_dir / "evidence-packet.json"
    _write_release_bound_packet(
        packet_path,
        manifest_relative_path="evidence/evaluation-summary.json",
        artifact_roots=(packet_dir, repo),
    )
    _init_git_repo(repo)

    ambiguous = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(packet_path),
            "--allow-missing-efficacy-for-migration",
        ],
    )
    explicit = RUNNER.invoke(
        app,
        [
            "ci",
            "gate",
            str(packet_path),
            "--artifact-root",
            str(packet_dir),
            "--allow-missing-efficacy-for-migration",
        ],
    )

    assert ambiguous.exit_code == 2, ambiguous.output
    assert "artifact root is ambiguous" in ambiguous.output
    assert "--artifact-root" in unstyle(ambiguous.output)
    assert explicit.exit_code == 0, explicit.output


def test_ci_command_writes_reports_packet_manifest_and_diagnostics(tmp_path: Path) -> None:
    compiled_path, baseline_path, candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "ci-report"

    result = RUNNER.invoke(
        app,
        [
            "ci",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--baseline",
            str(baseline_path),
            "--out-dir",
            str(out_dir),
            "--report-mode",
            "full",
            "--allow-missing-efficacy-for-migration",
        ],
    )

    assert result.exit_code == 1, result.output
    assert (out_dir / "evaluation-report.json").exists()
    assert (out_dir / "comparison-report.json").exists()
    assert (out_dir / "evidence-packet.json").exists()
    assert (out_dir / "evidence-packet.md").exists()
    graph_path = out_dir / "assurance-evidence-graph.json"
    assert graph_path.exists()
    assert (out_dir / "release-artifact-manifest.json").exists()
    assert (out_dir / "dependency-inventory.json").exists()
    diagnostics = json.loads((out_dir / "ci-diagnostics.json").read_text(encoding="utf-8"))
    assert diagnostics["exit_code"] == 1
    assert diagnostics["outcome"] == "fail"
    assert diagnostics["reason_code"] == "MATERIAL_CLAIM_MISSING_EVIDENCE"
    assert diagnostics["artifact_path"].endswith("evidence-packet.json")
    packet = json.loads((out_dir / "evidence-packet.json").read_text(encoding="utf-8"))
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    assert packet["environment"]["dependency_inventory_digest"]
    assert "python_executable" not in packet["environment"]
    assert packet["release_manifest"]["artifacts"]
    assert packet["evidence_graph_digest"] == graph["graph_digest"]
    graph_digest = next(
        item for item in packet["artifact_digests"] if item["role"] == "assurance-evidence-graph"
    )
    graph_manifest = next(
        item
        for item in packet["release_manifest"]["artifacts"]
        if item["role"] == "assurance-evidence-graph"
    )
    assert graph_digest["sha256"] == file_sha256(graph_path)
    assert graph_manifest["sha256"] == graph_digest["sha256"]
    assert graph_manifest["path"].endswith("assurance-evidence-graph.json")
    inventory = json.loads((out_dir / "dependency-inventory.json").read_text(encoding="utf-8"))
    assert inventory["artifact_kind"] == "dependency-inventory"
    assert inventory["format"] == "agent-assure-dependency-inventory-v0.1"


def test_run_ci_trusted_gate_rejects_summary_swap_after_creation_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compiled_path, baseline_path, _candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "swap-after-summary-snapshot"
    original_write_graph = write_evidence_graph
    swapped = False

    def swap_summary_after_snapshot(graph: AssuranceEvidenceGraph, path: Path) -> None:
        nonlocal swapped
        original_write_graph(graph, path)
        swapped = True
        replacement = EvaluationSummary(
            runset_id="post-snapshot-replacement",
            runset_digest="f" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.pass_,
        )
        _write_json(path.parent / "evaluation-summary.json", replacement.model_dump(mode="json"))

    monkeypatch.setattr(ci_module, "write_evidence_graph", swap_summary_after_snapshot)

    result = run_ci(
        baseline_path,
        suite_path=compiled_path,
        out_dir=out_dir,
        allow_missing_efficacy_for_migration=True,
    )

    assert swapped
    assert result.decision.exit_code == 2
    assert result.decision.outcome.value == "invalid"
    assert "source file digest does not match release manifest" in result.decision.message
    assert result.decision.artifact_path == ""
    assert not out_dir.exists()


def test_ci_packet_publication_rolls_back_graph_and_packet_on_late_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compiled_path, baseline_path, _candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "late-packet-failure"

    def fail_markdown_write(*_args: object, **_kwargs: object) -> None:
        raise OSError("injected late CI packet failure")

    monkeypatch.setattr(
        ci_module,
        "write_evidence_packet_markdown",
        fail_markdown_write,
    )

    with pytest.raises(OSError, match="injected late CI packet failure"):
        run_ci(
            baseline_path,
            suite_path=compiled_path,
            out_dir=out_dir,
            allow_missing_efficacy_for_migration=True,
        )

    for filename in (
        "assurance-evidence-graph.json",
        "release-artifact-manifest.json",
        "evidence-packet.json",
        "evidence-packet.md",
    ):
        assert not (out_dir / filename).exists()


@pytest.mark.parametrize("invalid_input", ("suite", "candidate"))
@pytest.mark.parametrize("seed_prior_outputs", (False, True))
def test_run_ci_invalid_inputs_never_mutate_the_public_output_generation(
    tmp_path: Path,
    invalid_input: str,
    seed_prior_outputs: bool,
) -> None:
    compiled_path, baseline_path, _candidate_path = _write_inputs(tmp_path)
    invalid_path = tmp_path / f"invalid-{invalid_input}.json"
    _write_json(invalid_path, {})
    out_dir = tmp_path / f"invalid-{invalid_input}-output-{seed_prior_outputs}"
    prior = _seed_complete_ci_generation(out_dir) if seed_prior_outputs else None

    with pytest.raises(ValueError):
        run_ci(
            invalid_path if invalid_input == "candidate" else baseline_path,
            suite_path=invalid_path if invalid_input == "suite" else compiled_path,
            out_dir=out_dir,
            allow_missing_efficacy_for_migration=True,
        )

    if prior is None:
        assert not out_dir.exists()
    else:
        assert _capture_directory_files(out_dir) == prior


@pytest.mark.parametrize("seed_prior_outputs", (False, True))
def test_run_ci_late_render_failure_preserves_the_complete_public_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    seed_prior_outputs: bool,
) -> None:
    compiled_path, baseline_path, _candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / f"late-render-output-{seed_prior_outputs}"
    prior = _seed_complete_ci_generation(out_dir) if seed_prior_outputs else None

    def fail_markdown_write(*_args: object, **_kwargs: object) -> None:
        raise OSError("injected late CI packet render failure")

    monkeypatch.setattr(ci_module, "write_evidence_packet_markdown", fail_markdown_write)

    with pytest.raises(OSError, match="injected late CI packet render failure"):
        run_ci(
            baseline_path,
            suite_path=compiled_path,
            out_dir=out_dir,
            allow_missing_efficacy_for_migration=True,
        )

    if prior is None:
        assert not out_dir.exists()
    else:
        assert _capture_directory_files(out_dir) == prior


def test_run_ci_publication_failure_restores_replaced_and_deleted_owned_outputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compiled_path, baseline_path, _candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "publication-rollback"
    prior = _seed_complete_ci_generation(out_dir)
    original_unlink = unlink_file_if_exists

    def fail_after_first_stale_delete(path: Path) -> None:
        if path.name == "comparison-summary.json":
            raise OSError("injected stale-output deletion failure")
        original_unlink(path)

    monkeypatch.setattr(ci_module, "unlink_file_if_exists", fail_after_first_stale_delete)

    with pytest.raises(OSError, match="injected stale-output deletion failure"):
        run_ci(
            baseline_path,
            suite_path=compiled_path,
            out_dir=out_dir,
            allow_missing_efficacy_for_migration=True,
        )

    assert _capture_directory_files(out_dir) == prior


def test_full_ci_fails_closed_when_generated_packet_lacks_efficacy(tmp_path: Path) -> None:
    compiled_path, baseline_path, _candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "default-missing-efficacy"

    result = RUNNER.invoke(
        app,
        [
            "ci",
            str(baseline_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(out_dir),
            "--format",
            "json",
        ],
    )

    assert result.exit_code == 2, result.output
    decision = json.loads(result.output)
    assert decision["outcome"] == "invalid"
    assert decision["efficacy_evidence"] == "absent"
    assert decision["efficacy_verification"] == "strict"
    assert decision["efficacy_required"] is True
    assert "default evidence-packet gate" in decision["message"]


def test_full_ci_preserves_control_failure_when_generated_packet_lacks_efficacy(
    tmp_path: Path,
) -> None:
    compiled_path, _baseline_path, candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "failed-control-and-missing-efficacy"

    result = RUNNER.invoke(
        app,
        [
            "ci",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(out_dir),
            "--format",
            "json",
        ],
    )

    assert result.exit_code == 2, result.output
    decision = json.loads(result.output)
    assert decision["outcome"] == "invalid"
    assert decision["reason_code"] == "MATERIAL_CLAIM_MISSING_EVIDENCE"
    assert decision["efficacy_evidence"] == "absent"
    assert "default evidence-packet gate" in decision["message"]
    assert "underlying packet component decision preserved" in decision["message"]
    assert "outcome=fail" in decision["message"]
    assert decision["control_decision"]["outcome"] == "fail"
    assert decision["control_decision"]["reason_code"] == "MATERIAL_CLAIM_MISSING_EVIDENCE"
    assert decision["efficacy_decision"]["outcome"] == "invalid"
    assert decision["efficacy_decision"]["reason_code"] is None
    diagnostics = json.loads((out_dir / "ci-diagnostics.json").read_text(encoding="utf-8"))
    assert diagnostics["reason_code"] == "MATERIAL_CLAIM_MISSING_EVIDENCE"
    assert diagnostics["efficacy_evidence"] == "absent"
    assert diagnostics["control_decision"] == decision["control_decision"]
    assert diagnostics["efficacy_decision"] == decision["efficacy_decision"]


def test_full_ci_blocks_configured_not_evaluated_control_by_default(
    tmp_path: Path,
) -> None:
    compiled = compile_suite(SUITE)
    baseline = run_suite(compiled, load_variant_config(BASELINE), SUITE.parent)
    no_tool_observations = baseline.model_copy(
        update={
            "runset_id": "configured-tool-policy-without-observations",
            "runs": tuple(run.model_copy(update={"tools": ()}) for run in baseline.runs),
        }
    )
    compiled_path = tmp_path / "tool-policy.compiled.json"
    candidate_path = tmp_path / "tool-policy-no-observations.json"
    write_compiled_suite(compiled, compiled_path)
    write_runset(no_tool_observations, candidate_path)
    today = ci_module._current_gate_verification_date()
    not_evaluated_findings = tuple(
        finding
        for finding in evaluate_runset(
            compiled, no_tool_observations
        ).candidate_vs_expectations.findings
        if finding.state is GateState.not_evaluated
    )
    waivers = tuple(
        Waiver(
            waiver_id=f"not-evaluated-waiver-{index}",
            owner=f"not-evaluated-owner-{index}",
            rationale="prove a waiver cannot convert missing evaluation into authorization",
            reason_code=finding.reason_code,
            finding_id=finding.finding_id,
            artifact_digest=runset_digest(no_tool_observations),
            expires_on=today + timedelta(days=1),
            reviewer=f"not-evaluated-reviewer-{index}",
        )
        for index, finding in enumerate(not_evaluated_findings)
    )
    waiver_path = tmp_path / "not-evaluated-waivers.json"
    _write_json(waiver_path, [waiver.model_dump(mode="json") for waiver in waivers])

    blocked = RUNNER.invoke(
        app,
        [
            "ci",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(tmp_path / "blocked-tool-policy"),
            "--allow-missing-efficacy-for-migration",
            "--format",
            "json",
        ],
    )
    advisory = RUNNER.invoke(
        app,
        [
            "ci",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(tmp_path / "advisory-tool-policy"),
            "--allow-missing-efficacy-for-migration",
            "--allow-not-evaluated",
            "--format",
            "json",
        ],
    )
    attempted_waiver = RUNNER.invoke(
        app,
        [
            "ci",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(tmp_path / "waived-tool-policy"),
            "--waiver",
            str(waiver_path),
            "--today",
            today.isoformat(),
            "--allow-missing-efficacy-for-migration",
            "--format",
            "json",
        ],
    )

    assert blocked.exit_code == 1, blocked.output
    blocked_decision = json.loads(blocked.output)
    assert blocked_decision["outcome"] == "fail"
    assert "state=not_evaluated" in blocked_decision["message"]
    blocked_summary = json.loads(
        (tmp_path / "blocked-tool-policy" / "evaluation-summary.json").read_text(encoding="utf-8")
    )
    assert blocked_summary["state"] == "not_evaluated"
    assert {
        finding["control_id"]
        for finding in blocked_summary["findings"]
        if finding["state"] == "not_evaluated"
    } == {"tool_allowlist"}

    assert advisory.exit_code == 0, advisory.output
    advisory_decision = json.loads(advisory.output)
    assert advisory_decision["outcome"] == "not_evaluated"
    assert advisory_decision["exit_code"] == 0

    assert attempted_waiver.exit_code == 1, attempted_waiver.output
    waiver_decision = json.loads(attempted_waiver.output)
    assert waiver_decision["outcome"] == "fail"
    assert waiver_decision["waiver_authorization"] == "not_applicable"
    waived_report = json.loads(
        (tmp_path / "waived-tool-policy" / "evaluation-report.json").read_text(encoding="utf-8")
    )
    assert all(
        finding["state"] == "not_evaluated"
        for finding in waived_report["candidate_vs_expectations"]["findings"]
    )
    assert {disposition["status"] for disposition in waived_report["waiver_dispositions"]} == {
        "unmatched_finding"
    }
    assert waived_report["candidate_vs_expectations"]["replay_context"]["waivers"] == []


def test_successful_non_assurance_full_ci_json_exposes_structural_decision(
    tmp_path: Path,
) -> None:
    compiled_path, baseline_path, _candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "passing-ci-report"

    result = RUNNER.invoke(
        app,
        [
            "ci",
            str(baseline_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(out_dir),
            "--format",
            "json",
            "--allow-missing-efficacy-for-migration",
        ],
    )

    assert result.exit_code == 0, result.output
    decision = json.loads(result.output)
    assert decision["outcome"] == "pass"
    assert decision["exit_code"] == 0
    assert decision["artifact_kind"] == "evidence-packet"
    assert decision["artifact_path"] == str(out_dir / "evidence-packet.json")
    assert decision["reason_code"] is None
    assert "policy_profile=non-assurance-migration" in decision["message"]


def test_full_ci_authorizes_exact_waived_warning_and_preserves_reports(
    tmp_path: Path,
) -> None:
    compiled_path, _baseline_path, candidate_path = _write_inputs(tmp_path)
    compiled = compile_suite(SUITE)
    candidate = run_suite(
        compiled,
        load_variant_config(EVIDENCE_CANDIDATE),
        SUITE.parent,
    )
    finding = evaluate_runset(compiled, candidate).candidate_vs_expectations.findings[0]
    today = date.today()
    waiver = Waiver(
        waiver_id="strict-ci-warning-waiver",
        owner="ci-security-owner",
        rationale="retain the finding for review while proving CI remains blocking",
        reason_code=finding.reason_code,
        finding_id=finding.finding_id,
        artifact_digest=runset_digest(candidate),
        expires_on=today + timedelta(days=1),
        reviewer="ci-security-reviewer",
    )
    waiver_path = tmp_path / "waiver.json"
    _write_json(waiver_path, waiver.model_dump(mode="json"))
    out_dir = tmp_path / "strict-warning-ci"

    result = RUNNER.invoke(
        app,
        [
            "ci",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(out_dir),
            "--waiver",
            str(waiver_path),
            "--today",
            today.isoformat(),
            "--allow-missing-efficacy-for-migration",
            "--format",
            "json",
        ],
    )

    assert result.exit_code == 0, result.output
    decision = json.loads(result.output)
    assert decision["outcome"] == "review"
    assert decision["exit_code"] == 0
    assert decision["waiver_authorization"] == "authorized_exact"
    assert "authorized-exact-waiver" in decision["message"]
    for filename in (
        "evaluation-report.json",
        "evaluation-summary.json",
        "evidence-packet.json",
    ):
        assert (out_dir / filename).is_file()
    assert not (out_dir / "ci-diagnostics.json").exists()
    summary = json.loads((out_dir / "evaluation-summary.json").read_text(encoding="utf-8"))
    assert summary["state"] == "warn"
    assert summary["replay_context"]["gate_profile"]["fail_on_warn"] is True
    report = json.loads((out_dir / "evaluation-report.json").read_text(encoding="utf-8"))
    assert any(item["state"] == "warn" for item in report["warning_controls"])


def test_run_ci_publishes_exact_replay_context_for_active_waiver(
    tmp_path: Path,
) -> None:
    compiled_path, baseline_path, candidate_path = _write_inputs(tmp_path)
    compiled = compile_suite(SUITE)
    candidate = run_suite(
        compiled,
        load_variant_config(EVIDENCE_CANDIDATE),
        SUITE.parent,
    )
    finding = evaluate_runset(compiled, candidate).candidate_vs_expectations.findings[0]
    today = ci_module._current_gate_verification_date()
    waiver = Waiver(
        waiver_id="ci-replay-waiver",
        owner="private-owner-not-persisted",
        rationale="private-rationale-not-persisted",
        reason_code=finding.reason_code,
        finding_id=finding.finding_id,
        artifact_digest=runset_digest(candidate),
        expires_on=today + timedelta(days=1),
        reviewer="private-reviewer-not-persisted",
    )
    out_dir = tmp_path / "waiver-replay-ci"

    result = run_ci(
        candidate_path,
        suite_path=compiled_path,
        baseline_runset_path=baseline_path,
        out_dir=out_dir,
        waivers=(waiver,),
        today=today,
        allow_missing_efficacy_for_migration=True,
    )

    assert result.decision.outcome.value != "invalid"
    assert result.packet_path.exists()
    packet = json.loads(result.packet_path.read_text(encoding="utf-8"))
    context = packet["evaluation"]["replay_context"]
    assert packet["evaluation"]["state"] == "warn"
    assert context["evaluation_date"] == today.isoformat()
    assert context["waivers"] == [
        {
            "artifact_digest": runset_digest(candidate),
            "expires_on": waiver.expires_on.isoformat(),
            "finding_id": waiver.finding_id,
            "owner": waiver.owner,
            "rationale": waiver.rationale,
            "reason_code": waiver.reason_code.value,
            "reviewer": waiver.reviewer,
            "waiver_id": waiver.waiver_id,
        }
    ]
    rendered = json.dumps(context)
    assert waiver.owner in rendered
    assert waiver.rationale in rendered
    assert waiver.reviewer in rendered


def test_run_ci_cannot_backdate_waiver_authorization(
    tmp_path: Path,
) -> None:
    compiled_path, _baseline_path, candidate_path = _write_inputs(tmp_path)
    compiled = compile_suite(SUITE)
    candidate = run_suite(
        compiled,
        load_variant_config(EVIDENCE_CANDIDATE),
        SUITE.parent,
    )
    finding = evaluate_runset(compiled, candidate).candidate_vs_expectations.findings[0]
    verification_date = ci_module._current_gate_verification_date()
    historical_date = verification_date - timedelta(days=2)
    waiver = Waiver(
        waiver_id="ci-backdated-waiver",
        owner="ci-backdated-owner",
        rationale="prove replay date cannot revive expired release authority",
        reason_code=finding.reason_code,
        finding_id=finding.finding_id,
        artifact_digest=runset_digest(candidate),
        expires_on=historical_date + timedelta(days=1),
        reviewer="ci-backdated-reviewer",
    )
    out_dir = tmp_path / "backdated-waiver-ci"

    result = run_ci(
        candidate_path,
        suite_path=compiled_path,
        out_dir=out_dir,
        gate_profile=GateProfile(fail_on_warn=True),
        waivers=(waiver,),
        today=historical_date,
        allow_missing_efficacy_for_migration=True,
    )

    assert result.decision.exit_code == 1
    assert result.decision.outcome.value == "fail"
    assert result.decision.waiver_authorization.value == "not_applicable"
    packet = json.loads(result.packet_path.read_text(encoding="utf-8"))
    assert packet["evaluation"]["state"] == "warn"
    assert packet["evaluation"]["replay_context"]["evaluation_date"] == (
        historical_date.isoformat()
    )


def test_run_ci_publishes_exact_replay_context_for_custom_gate_profile(
    tmp_path: Path,
) -> None:
    compiled_path, baseline_path, candidate_path = _write_inputs(tmp_path)
    profile = GateProfile(
        profile_id="blockers-only-ci-replay",
        fail_severities=(Severity.blocker,),
        fail_reason_codes=(),
    )
    out_dir = tmp_path / "custom-profile-replay-ci"

    result = run_ci(
        candidate_path,
        suite_path=compiled_path,
        baseline_runset_path=baseline_path,
        out_dir=out_dir,
        gate_profile=profile,
        today=date(2026, 8, 27),
        allow_missing_efficacy_for_migration=True,
    )

    assert result.decision.outcome.value != "invalid"
    assert result.packet_path.exists()
    packet = json.loads(result.packet_path.read_text(encoding="utf-8"))
    context = packet["evaluation"]["replay_context"]
    assert packet["evaluation"]["state"] == "warn"
    assert context["gate_profile"] == {
        "fail_on_not_evaluated": False,
        "fail_on_warn": False,
        "fail_reason_codes": [],
        "fail_severities": ["blocker"],
        "profile_id": profile.profile_id,
    }


def test_run_ci_custom_fail_on_warn_blocks_advisory_candidate_and_packet(
    tmp_path: Path,
) -> None:
    compiled_path, _baseline_path, candidate_path = _write_inputs(tmp_path)
    profile = GateProfile(
        profile_id="strict-custom-warning-policy",
        fail_severities=(Severity.blocker,),
        fail_reason_codes=(),
        fail_on_warn=True,
    )
    out_dir = tmp_path / "strict-custom-warning-ci"

    result = run_ci(
        candidate_path,
        suite_path=compiled_path,
        out_dir=out_dir,
        gate_profile=profile,
        allow_missing_efficacy_for_migration=True,
    )

    summary = json.loads((out_dir / "evaluation-summary.json").read_text(encoding="utf-8"))
    packet = json.loads((out_dir / "evidence-packet.json").read_text(encoding="utf-8"))
    assert summary["state"] == "warn"
    assert summary["replay_context"]["gate_profile"]["fail_on_warn"] is True
    assert packet["evaluation"]["state"] == "warn"
    assert result.decision.exit_code == 1
    assert result.decision.outcome.value == "fail"
    assert result.decision.artifact_kind == "evidence-packet"
    assert "state=warn" in result.decision.message


def test_run_ci_fail_fast_stops_before_baseline_for_custom_warning_policy(
    tmp_path: Path,
) -> None:
    compiled_path, baseline_path, candidate_path = _write_inputs(tmp_path)
    profile = GateProfile(
        profile_id="strict-custom-warning-fail-fast",
        fail_severities=(Severity.blocker,),
        fail_reason_codes=(),
        fail_on_warn=True,
    )
    out_dir = tmp_path / "strict-custom-warning-fail-fast"

    result = run_ci(
        candidate_path,
        suite_path=compiled_path,
        baseline_runset_path=baseline_path,
        out_dir=out_dir,
        report_mode="fail-fast",
        gate_profile=profile,
        allow_missing_efficacy_for_migration=True,
    )

    summary = json.loads((out_dir / "evaluation-summary.json").read_text(encoding="utf-8"))
    assert summary["state"] == "warn"
    assert result.decision.exit_code == 1
    assert not (out_dir / "comparison-report.json").exists()
    assert not (out_dir / "comparison-summary.json").exists()


def test_run_ci_propagates_custom_warning_policy_through_persistent_comparison(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    compiled = compile_suite(SUITE)
    baseline = run_suite(
        compiled,
        load_variant_config(EVIDENCE_CANDIDATE),
        SUITE.parent,
    )
    candidate = baseline.model_copy(update={"runset_id": f"{baseline.runset_id}-candidate"})
    compiled_path = tmp_path / "suite.compiled.json"
    baseline_path = tmp_path / "persistent-baseline.json"
    candidate_path = tmp_path / "persistent-candidate.json"
    write_compiled_suite(compiled, compiled_path)
    write_runset(baseline, baseline_path)
    write_runset(candidate, candidate_path)
    profile = GateProfile(
        profile_id="strict-persistent-warning",
        fail_severities=(Severity.blocker,),
        fail_reason_codes=(),
        fail_on_warn=True,
    )
    evaluation_gate = Mock(wraps=ci_module.gate_evaluation_summary)
    comparison_gate = Mock(wraps=ci_module.gate_comparison_summary)
    packet_gate = Mock(wraps=ci_module.gate_evidence_packet)
    monkeypatch.setattr(ci_module, "gate_evaluation_summary", evaluation_gate)
    monkeypatch.setattr(ci_module, "gate_comparison_summary", comparison_gate)
    monkeypatch.setattr(ci_module, "gate_evidence_packet", packet_gate)
    out_dir = tmp_path / "strict-persistent-warning-ci"

    result = run_ci(
        candidate_path,
        suite_path=compiled_path,
        baseline_runset_path=baseline_path,
        out_dir=out_dir,
        gate_profile=profile,
        allow_missing_efficacy_for_migration=True,
    )

    comparison = json.loads((out_dir / "comparison-summary.json").read_text(encoding="utf-8"))
    assert comparison["classification"] == "persistent_failure"
    assert comparison["baseline_state"] == "warn"
    assert comparison["candidate_state"] == "warn"
    assert result.decision.exit_code == 1
    assert [call.kwargs.get("fail_on_warn") for call in evaluation_gate.call_args_list] == [
        True,
        True,
    ]
    assert [call.kwargs.get("fail_on_warn") for call in comparison_gate.call_args_list] == [
        True,
        True,
    ]
    assert [call.kwargs.get("fail_on_warn") for call in packet_gate.call_args_list] == [True]


def test_ci_command_removes_outputs_that_are_stale_for_the_next_run(
    tmp_path: Path,
) -> None:
    compiled_path, baseline_path, candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "reused-ci-report"

    failing = RUNNER.invoke(
        app,
        [
            "ci",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--baseline",
            str(baseline_path),
            "--out-dir",
            str(out_dir),
            "--report-mode",
            "full",
            "--allow-missing-efficacy-for-migration",
        ],
    )
    assert failing.exit_code == 1, failing.output
    assert (out_dir / "comparison-report.json").exists()
    assert (out_dir / "ci-diagnostics.json").exists()

    passing = RUNNER.invoke(
        app,
        [
            "ci",
            str(baseline_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(out_dir),
            "--report-mode",
            "full",
            "--allow-missing-efficacy-for-migration",
        ],
    )

    assert passing.exit_code == 0, passing.output
    for stale_name in (
        "comparison-report.json",
        "comparison-summary.json",
        "comparison-report.md",
        "ci-diagnostics.json",
    ):
        assert not (out_dir / stale_name).exists()


def test_ci_command_refuses_a_linked_output_directory_without_deleting_stale_files(
    tmp_path: Path,
) -> None:
    compiled_path, baseline_path, _candidate_path = _write_inputs(tmp_path)
    real_out = tmp_path / "real-output"
    linked_out = tmp_path / "linked-output"
    real_out.mkdir()
    stale_diagnostics = real_out / "ci-diagnostics.json"
    stale_diagnostics.write_text("keep\n", encoding="utf-8")
    try:
        linked_out.symlink_to(real_out, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks unavailable: {exc}")

    result = RUNNER.invoke(
        app,
        [
            "ci",
            str(baseline_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(linked_out),
        ],
    )

    assert result.exit_code == 2, result.output
    assert stale_diagnostics.read_text(encoding="utf-8") == "keep\n"


def test_ci_command_refuses_an_input_at_an_owned_output_path(
    tmp_path: Path,
) -> None:
    compiled_path, baseline_path, _candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "aliased-ci-report"
    out_dir.mkdir()
    aliased_candidate = out_dir / "evaluation-report.json"
    aliased_candidate.write_bytes(baseline_path.read_bytes())
    original_digest = file_sha256(aliased_candidate)

    result = RUNNER.invoke(
        app,
        [
            "ci",
            str(aliased_candidate),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(out_dir),
        ],
    )

    assert result.exit_code == 2, result.output
    assert file_sha256(aliased_candidate) == original_digest


def test_ci_command_refuses_a_waiver_at_an_owned_output_path(
    tmp_path: Path,
) -> None:
    compiled_path, baseline_path, _candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "aliased-ci-waiver"
    out_dir.mkdir()
    aliased_waiver = out_dir / "ci-diagnostics.json"
    aliased_waiver.write_text("[]\n", encoding="utf-8")

    result = RUNNER.invoke(
        app,
        [
            "ci",
            str(baseline_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(out_dir),
            "--waiver",
            str(aliased_waiver),
        ],
    )

    assert result.exit_code == 2, result.output
    assert aliased_waiver.read_text(encoding="utf-8") == "[]\n"


@pytest.mark.parametrize(
    "env_var",
    (
        "AGENT_ASSURE_DEMO_EXPECTED_FAILURE",
        "AGENT_ASSURE_DEMO_NETWORK_DISABLED",
    ),
)
def test_demo_markers_do_not_affect_core_commands(tmp_path: Path, env_var: str) -> None:
    compiled_path, baseline_path, candidate_path = _write_inputs(tmp_path)
    env = {env_var: "1"}
    slug = env_var.lower()

    evaluate = RUNNER.invoke(
        app,
        [
            "evaluate",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(tmp_path / f"evaluate-report-{slug}"),
        ],
        env=env,
    )
    compare = RUNNER.invoke(
        app,
        [
            "compare",
            str(baseline_path),
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(tmp_path / f"compare-report-{slug}"),
        ],
        env=env,
    )
    ci = RUNNER.invoke(
        app,
        [
            "ci",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--baseline",
            str(baseline_path),
            "--out-dir",
            str(tmp_path / f"ci-report-with-demo-env-{slug}"),
            "--report-mode",
            "full",
            "--allow-missing-efficacy-for-migration",
        ],
        env=env,
    )
    failing_summary = tmp_path / f"failing-summary-{slug}.json"
    _write_json(
        failing_summary,
        EvaluationSummary(
            artifact_kind="evaluation-summary",
            runset_id="candidate",
            runset_digest="f" * 64,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.fail,
        ).model_dump(mode="json"),
    )
    gate = RUNNER.invoke(app, ["ci", "gate", str(failing_summary)], env=env)

    assert evaluate.exit_code == 1, evaluate.output
    assert compare.exit_code == 1, compare.output
    assert ci.exit_code == 1, ci.output
    assert gate.exit_code == 1, gate.output


def test_core_commands_accept_out_dir_outside_cwd(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    compiled_path, baseline_path, candidate_path = _write_inputs(workspace)
    lockfile = workspace / "requirements.lock"
    lockfile.write_text("agent-assure-test-lock\n", encoding="utf-8")
    _init_git_repo(workspace)
    out_root = tmp_path / "external-output"

    evaluate_out = out_root / "evaluate"
    evaluate = RUNNER.invoke(
        app,
        [
            "evaluate",
            str(baseline_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(evaluate_out),
        ],
    )

    compare_out = out_root / "compare"
    compare = RUNNER.invoke(
        app,
        [
            "compare",
            str(baseline_path),
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--out-dir",
            str(compare_out),
        ],
    )

    ci_out = out_root / "ci"
    ci = RUNNER.invoke(
        app,
        [
            "ci",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--baseline",
            str(baseline_path),
            "--out-dir",
            str(ci_out),
            "--report-mode",
            "full",
            "--allow-missing-efficacy-for-migration",
        ],
    )

    packet_summary = workspace / "evaluation-summary.json"
    packet_comparison = workspace / "comparison-summary.json"
    candidate_digest = "c" * 64
    _write_json(
        packet_summary,
        EvaluationSummary(
            artifact_kind="evaluation-summary",
            runset_id="candidate",
            runset_digest=candidate_digest,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            state=GateState.pass_,
        ).model_dump(mode="json"),
    )
    _write_json(
        packet_comparison,
        ComparisonSummary(
            artifact_kind="comparison-summary",
            baseline_runset_id="baseline",
            candidate_runset_id="candidate",
            baseline_runset_digest="b" * 64,
            candidate_runset_digest=candidate_digest,
            privacy_profile_id=PRIVACY_PROFILE_ID,
            privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
            classification=ComparisonClassification.provenance_only_change,
            fixture_equivalence_state=GateState.pass_,
        ).model_dump(mode="json"),
    )
    packet_out = out_root / "packet" / "evidence-packet.json"
    packet = RUNNER.invoke(
        app,
        [
            "packet",
            "build",
            str(packet_summary),
            "--comparison",
            str(packet_comparison),
            "--out",
            str(packet_out),
        ],
    )

    assert evaluate.exit_code == 0, evaluate.output
    assert compare.exit_code == 1, compare.output
    assert ci.exit_code == 1, ci.output
    assert packet.exit_code == 0, packet.output
    for command_out in (evaluate_out, compare_out, ci_out, packet_out.parent):
        assert (command_out / "release-artifact-manifest.json").exists()
        manifest = json.loads(
            (command_out / "release-artifact-manifest.json").read_text(encoding="utf-8")
        )
        environment = manifest["environment"]
        assert environment["git_commit"]
        assert environment["lockfile_path"] == "requirements.lock"
        assert environment["lockfile_digest"] == file_sha256(lockfile)
        assert not Path(environment["dependency_inventory_path"]).is_absolute()
        assert all(not Path(artifact["path"]).is_absolute() for artifact in manifest["artifacts"])


def test_ci_fail_fast_stops_before_comparison_after_candidate_blocker(tmp_path: Path) -> None:
    compiled_path, baseline_path, candidate_path = _write_inputs(tmp_path)
    out_dir = tmp_path / "ci-report"

    result = RUNNER.invoke(
        app,
        [
            "ci",
            str(candidate_path),
            "--suite",
            str(compiled_path),
            "--baseline",
            str(baseline_path),
            "--out-dir",
            str(out_dir),
            "--report-mode",
            "fail-fast",
            "--allow-missing-efficacy-for-migration",
        ],
    )

    assert result.exit_code == 1, result.output
    assert (out_dir / "evaluation-summary.json").exists()
    assert not (out_dir / "comparison-summary.json").exists()
    summary = json.loads((out_dir / "evaluation-summary.json").read_text(encoding="utf-8"))
    assert len(summary["findings"]) == 1
    report = json.loads((out_dir / "evaluation-report.json").read_text(encoding="utf-8"))
    assert report["metrics"]["blocking_findings"] >= 1
    assert report["metrics"]["findings_by_reason"]["MATERIAL_CLAIM_MISSING_EVIDENCE"] == 1


def _legacy_unbound_comparison_packet() -> EvidencePacket:
    evaluation = EvaluationSummary(
        schema_version="0.6.3",
        runset_id="same-display-id",
        runset_digest="d" * 64,
        privacy_profile_id=PRIVACY_PROFILE_ID,
        privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
        state=GateState.pass_,
    )
    comparison = ComparisonSummary(
        schema_version="0.6.3",
        baseline_runset_id="baseline",
        candidate_runset_id=evaluation.runset_id,
        privacy_profile_id=PRIVACY_PROFILE_ID,
        privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
        classification=ComparisonClassification.unchanged,
        fixture_equivalence_state=GateState.pass_,
        candidate_state=GateState.pass_,
    )
    return EvidencePacket(
        schema_version="0.6.3",
        packet_id="legacy-id-only-comparison",
        interpretation=("legacy compatibility regression",),
        evaluation=evaluation,
        comparison=comparison,
        artifact_digests=(
            PacketArtifactDigest(
                schema_version="0.6.3",
                role="evaluation-summary",
                sha256="e" * 64,
            ),
            PacketArtifactDigest(
                schema_version="0.6.3",
                role="comparison-summary",
                sha256="f" * 64,
            ),
        ),
        limitations=("legacy comparison omits authenticated RunSet digests",),
    )


def _write_release_bound_packet(
    packet_path: Path,
    *,
    manifest_relative_path: str,
    artifact_roots: tuple[Path, ...],
) -> None:
    evaluation = EvaluationSummary(
        runset_id="root-inference-candidate",
        runset_digest="c" * 64,
        privacy_profile_id=PRIVACY_PROFILE_ID,
        privacy_profile_digest=PRIVACY_PROFILE_DIGEST,
        state=GateState.pass_,
    )
    for artifact_root in artifact_roots:
        evaluation_path = artifact_root / Path(manifest_relative_path)
        evaluation_path.parent.mkdir(parents=True, exist_ok=True)
        _write_json(evaluation_path, evaluation.model_dump(mode="json"))
    evaluation_digest = file_sha256(artifact_roots[0] / Path(manifest_relative_path))
    manifest = ReleaseArtifactManifest(
        manifest_id="artifact-root-inference",
        artifacts=(
            ReleaseArtifact(
                role="evaluation-summary",
                path=manifest_relative_path,
                sha256=evaluation_digest,
            ),
        ),
        environment=EnvironmentInfo(platform="test", python_version="3.14"),
    )
    packet = EvidencePacket(
        packet_id="artifact-root-inference-packet",
        interpretation=("artifact root inference regression",),
        evaluation=evaluation,
        release_manifest=manifest,
        artifact_digests=(
            PacketArtifactDigest(
                role="evaluation-summary",
                sha256=evaluation_digest,
            ),
        ),
        limitations=("test fixture",),
    )
    packet_path.parent.mkdir(parents=True, exist_ok=True)
    _write_json(packet_path, packet.model_dump(mode="json"))


def _write_json(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")


def _write_inputs(tmp_path: Path) -> tuple[Path, Path, Path]:
    compiled = compile_suite(SUITE)
    baseline = run_suite(compiled, load_variant_config(BASELINE), SUITE.parent)
    candidate = run_suite(compiled, load_variant_config(EVIDENCE_CANDIDATE), SUITE.parent)
    compiled_path = tmp_path / "suite.compiled.json"
    baseline_path = tmp_path / "baseline.json"
    candidate_path = tmp_path / "candidate.json"
    write_compiled_suite(compiled, compiled_path)
    write_runset(baseline, baseline_path)
    write_runset(candidate, candidate_path)
    return compiled_path, baseline_path, candidate_path


def _seed_complete_ci_generation(out_dir: Path) -> dict[str, bytes]:
    out_dir.mkdir(parents=True)
    for index, name in enumerate(ci_module._CI_OUTPUT_FILENAMES):
        (out_dir / name).write_bytes(f"prior-owned-{index}:{name}\n".encode())
    (out_dir / "operator-notes.txt").write_bytes(b"unrelated operator evidence\n")
    return _capture_directory_files(out_dir)


def _capture_directory_files(out_dir: Path) -> dict[str, bytes]:
    return {
        path.name: path.read_bytes()
        for path in sorted(out_dir.iterdir(), key=lambda item: item.name)
        if path.is_file()
    }


def _init_git_repo(path: Path) -> None:
    commands = (
        ("init",),
        ("config", "user.email", "agent-assure@example.test"),
        ("config", "user.name", "Agent Assure Tests"),
        ("add", "."),
        ("commit", "-m", "test provenance root"),
    )
    for command in commands:
        try:
            subprocess.run(
                ("git", *command),
                cwd=path,
                check=True,
                capture_output=True,
                text=True,
            )
        except FileNotFoundError:
            pytest.skip("git is not available")
