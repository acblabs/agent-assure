"""Check probe selection before a workflow runs and against its later native results."""

import json
from pathlib import Path

import pytest

from scripts.v1_development_recipe import Recipe, main, sha
from tests.unit.governance import test_v1_development_policy as fixtures

authority_repo = fixtures.authority_repo

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_bytes()
INSTALLED = "Verify a fresh installed development wheel outside the source tree"
POLICY = "Revision 6.6 development contract checks"


def build(probe: dict[str, str], workflow: bytes = WORKFLOW) -> Recipe:
    return Recipe.read(
        json.dumps(
            {
                "format": "agent-assure-development-recipe/1",
                "workflow_digest": sha(workflow),
                "expected_jobs": [probe["job"]],
                "reference_inputs": {"reference": sha(b"reviewed")},
                "probes": {"check": probe},
            }
        ).encode()
    )


@pytest.mark.parametrize(
    ("job", "native", "step"),
    [
        ("test", "test (3.11)", INSTALLED),
        ("test", "test (3.14)", INSTALLED),
        ("test", "test (3.11)", "Retain the wheel used by the installed checks"),
        ("development-policy", POLICY, "Validate development eligibility"),
    ],
)
def test_supported_probe_matches_workflow_and_native_job(job: str, native: str, step: str) -> None:
    recipe = build({"job": job, "job_name": native, "step": step})
    recipe.verify_workflow(WORKFLOW)
    recipe.verify_probes({native: {f"Source job {job}", step}})
    with pytest.raises(ValueError, match="native check"):
        recipe.verify_probes({native: {step}})
    with pytest.raises(ValueError, match="native check"):
        recipe.verify_probes({job: {step, f"Source job {job}"}})


@pytest.mark.parametrize(
    ("probe", "error"),
    [
        ({"job": "test", "step": INSTALLED}, "job_name"),
        ({"job": "test", "job_name": "test (3.15)", "step": INSTALLED}, "job_name"),
        ({"job": "test", "job_name": "test (3.11)", "step": "Missing"}, "literal step"),
        ({"job": "development-policy", "step": "Validate development eligibility"}, "job_name"),
        ({"job": "windows-containment", "step": "Missing"}, "source marker"),
        (
            {
                "job": "test",
                "job_name": "test (3.12)",
                "step": "Retain the wheel used by the installed checks",
            },
            "inactive condition",
        ),
        (
            {"job": "test", "job_name": "test (3.11)", "step": "Source job test"},
            "distinct technical check",
        ),
    ],
)
def test_unreachable_probes_are_refused(probe: dict[str, str], error: str) -> None:
    with pytest.raises(ValueError, match=error):
        build(probe).verify_workflow(WORKFLOW)


@pytest.mark.parametrize(
    ("job", "native", "step"),
    [
        ("test", "test (3.11)", "Check Sprint 4 Unicode 16 fixture consumer contract"),
        (
            "s4-io-windows",
            "s4-io-windows (3.13)",
            "Check Sprint 4 Unicode 16 fixture consumer contract",
        ),
        ("test", "test (3.11)", "Check Sprint 4 STAT-01 exact replay and close/drain"),
        ("test", "test (3.11)", "Check Sprint 4 STAT-01 typed estimand translation"),
    ],
)
def test_guarded_probe_requires_native_success(job: str, native: str, step: str) -> None:
    recipe = build({"job": job, "job_name": native, "step": step})
    recipe.verify_workflow(WORKFLOW)
    marker = f"Source job {job}"
    with pytest.raises(ValueError, match="required native check"):
        recipe.verify_probes({native: {marker}})
    assert recipe.verify_probes({native: {marker, step}}) == {"check": "passed"}


def test_candidate_file_guard_must_be_literal_and_report_failures() -> None:
    workflow = b"""jobs:
  check:
    steps:
      - name: Source job check
      - name: verify
        if: hashFiles('tests/unit/example.py') != ''
"""
    probe = {"job": "check", "step": "verify"}
    build(probe, workflow).verify_workflow(workflow)
    for rejected in (
        workflow.replace(b"example.py", b"*.py"),
        workflow.replace(b"!= ''", b"== ''"),
        workflow + b"        continue-on-error: true\n",
    ):
        with pytest.raises(ValueError, match="unsupported or inactive condition"):
            build(probe, rejected).verify_workflow(rejected)


def test_ambiguous_names_and_workflow_mismatch_are_refused() -> None:
    workflow = b"""jobs:
  check:
    steps:
      - name: Source job check
      - name: verify
      - name: verify
"""
    recipe = build({"job": "check", "step": "verify"}, workflow)
    with pytest.raises(ValueError, match="one literal step"):
        recipe.verify_workflow(workflow)
    with pytest.raises(ValueError, match="differs"):
        recipe.verify_workflow(workflow + b"\n")
    duplicate = workflow + b"  check: {}\n"
    with pytest.raises(ValueError, match="duplicate workflow key"):
        build({"job": "check", "step": "verify"}, duplicate).verify_workflow(duplicate)


def test_retained_wheel_is_pinned_to_its_member_and_uploading_matrix_job() -> None:
    proposal = build({"job": "test", "job_name": "test (3.11)", "step": INSTALLED}).model_dump()
    proposal["wheel_file"] = "installed.whl"
    recipe = Recipe.read(json.dumps(proposal).encode())
    recipe.verify_workflow(WORKFLOW)
    assert recipe.verify_probes(
        {
            "test (3.11)": {
                "Source job test",
                INSTALLED,
                "Retain the wheel used by the installed checks",
            }
        }
    ) == {"check": "passed", "installed_wheel_upload": "passed"}
    for member, job in (("other.whl", "test (3.11)"), ("installed.whl", "test (3.12)")):
        proposal["wheel_file"] = member
        proposal["probes"]["check"]["job_name"] = job
        with pytest.raises(ValueError, match="installation probe from test"):
            Recipe.read(json.dumps(proposal).encode())

    # A repinned workflow must still upload the same attempt-specific artifact.
    modified = WORKFLOW.replace(b"name: development-inputs-", b"name: unrelated-")
    assert modified != WORKFLOW
    with pytest.raises(ValueError, match="retain the installed wheel"):
        recipe.model_copy(update={"workflow_digest": sha(modified)}).verify_workflow(modified)


def test_pin_refuses_missing_matrix_name_without_writing_a_recipe(
    authority_repo: tuple[Path, str, str], tmp_path: Path
) -> None:
    repo, base, _ = authority_repo
    spec = tmp_path / "probes.json"
    target = tmp_path / "recipe.json"
    spec.write_text(json.dumps({"probes": {"installed": {"job": "test", "step": INSTALLED}}}))
    assert (
        main(
            [
                str(spec),
                "--repo",
                str(repo),
                "--pin-from",
                base,
                "--reference",
                "design.txt",
                "--output",
                str(target),
            ]
        )
        == 1
    )
    assert not target.exists()
