"""Check the engineering workflow and byte-bound compatibility fixtures."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
from hatchling.builders.sdist import SdistBuilder

from scripts.export_engineering_ci import REQUIRED_JOBS, export
from scripts.v1_development_recipe import workflow_document

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
POST_RECEIPT = {"current-tooling-integrity", "integrated-candidate-gate"}


def test_local_working_documents_are_excluded_from_the_source_distribution() -> None:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    selector = SdistBuilder(str(ROOT), config=config).config
    assert selector.include_path("README.md", is_package=False)
    for name in ("README.md", "LICENSE", "pyproject.toml"):
        assert not selector.include_path(f".local/example/{name}", is_package=False)


@pytest.mark.parametrize(
    ("path", "size", "digest"),
    [
        (
            "tests/fixtures/v1/schema/wave2/historical-migration-cases.json",
            4476,
            "c981e421354e819e94e8ca59e1a2f3b08b413c653bab3c7f1e55ef6619b5aee8",
        ),
        (
            "tests/fixtures/v1/schema/wave2/ordering-terminal-count-cases.json",
            2567,
            "578354d5b3d49521d5d5717c03b0e14c5cd607e3d05765129fcc7a3b030ae5d7",
        ),
    ],
)
def test_git_staging_preserves_reviewed_evidence_bytes(path: str, size: int, digest: str) -> None:
    data = (ROOT / path).read_bytes()
    assert len(data) == size
    assert hashlib.sha256(data).hexdigest() == digest
    # Exercise the same clean filters as git add without changing the index or object store.
    git_hash = ["git", "hash-object", "--stdin"]
    raw = subprocess.check_output([*git_hash, "--no-filters"], cwd=ROOT, input=data)
    staged = subprocess.check_output([*git_hash, f"--path={path}"], cwd=ROOT, input=data)
    assert staged == raw


def test_push_and_pr_require_the_engineering_checks_without_final_owner_approval() -> None:
    workflow = workflow_document(WORKFLOW.read_bytes())
    # PyYAML's SafeLoader represents the unquoted Actions key "on" as True.
    triggers = workflow.get("on", workflow.get(True))
    assert {"push", "pull_request"} <= set(triggers)
    jobs = workflow["jobs"]
    assert len(REQUIRED_JOBS) == 19
    assert "s4-io-windows" in REQUIRED_JOBS
    assert {"schema-contracts", "windows-governance", "development-policy"} <= REQUIRED_JOBS
    assert POST_RECEIPT.isdisjoint(jobs)
    for job in jobs.values():
        for step in job["steps"]:
            assert "v1_s3e3_current_tooling.py check" not in step.get("run", "")

    gate = jobs["engineering-checks"]
    assert gate["if"] == "${{ always() }}"
    assert set(gate["needs"]) == REQUIRED_JOBS == set(jobs) - {"engineering-checks"}
    failure = gate["steps"][0]
    assert failure["run"] == "exit 1"
    assert all(f"needs.{name}.result != 'success'" in failure["if"] for name in gate["needs"])
    assert "continue-on-error" not in gate and "continue-on-error" not in failure
    checkout, export_step, upload = gate["steps"][1:]
    assert checkout["with"] == {
        "ref": "${{ github.sha }}",
        "fetch-depth": 0,
        "persist-credentials": False,
    }
    assert export_step["env"]["ENGINEERING_JOB_RESULTS"] == "${{ toJSON(needs) }}"
    assert export_step["run"] == "python -I scripts/export_engineering_ci.py"
    assert re.fullmatch(r"actions/upload-artifact@[0-9a-f]{40}", upload["uses"])
    assert upload["with"]["path"] == "${{ runner.temp }}/engineering-checks.json"
    assert upload["with"]["if-no-files-found"] == "error"
    assert all("if" not in step and "continue-on-error" not in step for step in gate["steps"][1:])

    policy = jobs["development-policy"]
    assert "if" not in policy and "continue-on-error" not in policy
    commands = [step["run"] for step in policy["steps"] if "run" in step]
    assert "python scripts/v1_development_eligibility.py check" in commands
    expected_tests = [
        "tests/unit/governance/test_v1_development_policy.py",
        "tests/unit/governance/test_v1_development_eligibility.py",
        "tests/unit/governance/test_v1_development_writer.py",
        "tests/unit/governance/test_v1_development_ci.py",
        "tests/unit/governance/test_v1_development_report.py",
        "tests/unit/governance/test_v1_development_owner_access.py",
        "tests/unit/governance/test_v1_development_recipe.py",
    ]
    assert any(all(path in command.split() for path in expected_tests) for command in commands)


@pytest.fixture
def runner_environment(tmp_path: Path) -> dict[str, str]:
    head = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip()
    return {
        "GITHUB_REPOSITORY": "test-org/test-repo",
        "GITHUB_WORKSPACE": str(ROOT),
        "GITHUB_SHA": head,
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_WORKFLOW_REF": "test-org/test-repo/.github/workflows/ci.yml@refs/pull/12/merge",
        "GITHUB_WORKFLOW_SHA": head,
        "GITHUB_RUN_ID": "457",
        "GITHUB_RUN_ATTEMPT": "3",
        "ENGINEERING_JOB_RESULTS": json.dumps(
            {
                job: {"result": "success", "outputs": {"unrelated": "omit me"}}
                for job in REQUIRED_JOBS
            }
        ),
        "RUNNER_TEMP": str(tmp_path),
    }


def test_engineering_ci_export_binds_measured_source_and_workflow_run(
    runner_environment: dict[str, str],
) -> None:
    report = json.loads(export(runner_environment).read_bytes())
    commit = runner_environment["GITHUB_SHA"]
    tree = subprocess.check_output(
        ["git", "-C", str(ROOT), "rev-parse", f"{commit}^{{tree}}"], text=True
    ).strip()
    definition = subprocess.check_output(
        ["git", "-C", str(ROOT), "cat-file", "blob", f"{commit}:.github/workflows/ci.yml"]
    )
    assert report["format"] == "agent-assure-engineering-ci/1"
    assert report["authorization_effect"] == "none"
    assert (report["commit"], report["tree"], report["workflow_sha"]) == (commit, tree, commit)
    assert report["workflow_file_digest"] == "sha256:" + hashlib.sha256(definition).hexdigest()
    assert (report["run_id"], report["run_attempt"]) == ("457", "3")
    assert report["workflow_ref"] == runner_environment["GITHUB_WORKFLOW_REF"]
    assert report["checks"] == {"combined_source_ci": "passed"}
    assert report["jobs"] == dict.fromkeys(REQUIRED_JOBS, "success")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("GITHUB_SHA", "0" * 40),
        ("GITHUB_WORKFLOW_REF", "other/repo/.github/workflows/ci.yml@refs/heads/main"),
        ("ENGINEERING_JOB_RESULTS", "{}"),
        ("ENGINEERING_JOB_RESULTS", '{"test":{"result":"success"}}'),
        ("ENGINEERING_JOB_RESULTS", '{"test":{"result":"failure"}}'),
        ("ENGINEERING_JOB_RESULTS", '{"test":{"result":"skipped"}}'),
    ],
)
def test_incomplete_or_mismatched_observations_do_not_export(
    runner_environment: dict[str, str], field: str, value: str
) -> None:
    runner_environment[field] = value
    with pytest.raises(ValueError):
        export(runner_environment)
    assert not (Path(runner_environment["RUNNER_TEMP"]) / "engineering-checks.json").exists()
