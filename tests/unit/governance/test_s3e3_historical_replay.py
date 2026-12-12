from __future__ import annotations

import io
import shlex
import tarfile
from pathlib import Path

import pytest
import yaml

from scripts import replay_s3e3_historical_contracts as replay


def test_pins_and_narrow_default_selection() -> None:
    assert replay.TAG_OBJECT == "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
    assert replay.TAG_COMMIT == "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"
    assert sum(replay.SELECTOR_COUNTS[s] for s in replay.validate_selectors([])) == 112
    headroom = (
        "tests/integration/test_external_pilot_kit.py::"
        "test_built_wheel_retains_bounded_structural_scan_headroom"
    )
    assert replay.validate_selectors([headroom]) == [headroom]
    with pytest.raises(replay.HistoricalReplayError, match="allowlist"):
        replay.validate_selectors(["tests/integration/test_external_pilot_kit.py"])
    with pytest.raises(replay.HistoricalReplayError, match="duplicate"):
        replay.validate_selectors([headroom, headroom])


def test_ci_historical_replay_is_an_explicit_separate_noncoverage_oracle() -> None:
    workflow = yaml.safe_load(
        (replay.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    historical_selectors: list[str] = []
    manifest = replay.s3e3_test_lanes.load_manifest(replay.ROOT)
    for job, expected in (
        ("historical-contract-replay", 113),
        ("historical-consumer-replay", 239),
    ):
        steps = jobs[job]["steps"]
        assert all("continue-on-error" not in step for step in steps)
        checkout = steps[0]
        assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}
        commands = [step["run"] for step in steps if "run" in step]
        assert len(commands) == 1
        args = shlex.split(commands[0])
        assert args[:2] == ["python", "scripts/replay_s3e3_historical_contracts.py"]
        assert "--allow-index" in args
        selectors = [args[i + 1] for i, value in enumerate(args) if value == "--test-path"]
        assert replay.validate_selectors(selectors) == selectors
        assert sum(replay.SELECTOR_COUNTS[s] for s in selectors) == expected
        assert not any("upload-artifact" in step.get("uses", "") for step in steps)
        assert not any("coverage" in step.get("name", "").lower() for step in steps)
        if job == "historical-consumer-replay":
            assert set(manifest.nodeids).intersection(selectors) == set(
                replay.UBUNTU_REVIEWED_CASES
            )
        historical_selectors.extend(selectors)
    assert len(historical_selectors) == len(set(historical_selectors))
    assert jobs["historical-consumer-replay"]["runs-on"] == "ubuntu-24.04"
    assert jobs["historical-consumer-replay"]["steps"][1]["with"]["python-version"] == "3.11.17"
    reviewed_job = jobs["historical-reviewed-lane-replay"]
    assert reviewed_job["runs-on"] == "windows-2025"
    assert (
        "tests/unit/test_controls_mutation_onboarding.py::"
        "test_scaffold_rejects_explicit_network_path_without_access"
    ) in manifest.nodeids
    assert reviewed_job["steps"][0]["with"] == {
        "fetch-depth": 0,
        "persist-credentials": False,
    }
    commands = [step["run"] for step in reviewed_job["steps"] if "run" in step]
    assert len(commands) == 1
    args = shlex.split(commands[0])
    assert args[:2] == ["python", "scripts/replay_s3e3_historical_contracts.py"]
    assert "--reviewed-lane" in args
    assert args[args.index("--scratch") + 1] == (
        "${{ runner.temp }}/s3e3-reviewed-${{ github.run_id }}-${{ github.run_attempt }}"
    )
    assert "--test-path" not in args
    assert all("continue-on-error" not in step for step in reviewed_job["steps"])
    assert not any("upload-artifact" in step.get("uses", "") for step in reviewed_job["steps"])
    assert set(jobs["coverage-gate"]["needs"]) == {
        "coverage-shards",
        "historical-contract-replay",
        "historical-consumer-replay",
        "historical-reviewed-lane-replay",
    }
    for job in (
        "historical-contract-replay",
        "historical-consumer-replay",
        "historical-reviewed-lane-replay",
    ):
        assert f"needs.{job}.result != 'success'" in jobs["coverage-gate"]["steps"][1]["if"]


def test_scratch_is_new_and_outside_candidate(tmp_path: Path) -> None:
    candidate = tmp_path / "candidate"
    candidate.mkdir()
    target = tmp_path / "historical-replay"
    assert replay.validate_scratch(target, candidate=candidate) == target
    with pytest.raises(replay.HistoricalReplayError, match="outside"):
        replay.validate_scratch(candidate / "history", candidate=candidate)
    with pytest.raises(replay.HistoricalReplayError, match="absolute"):
        replay.validate_scratch(Path("history"), candidate=candidate)
    target.mkdir()
    with pytest.raises(replay.HistoricalReplayError, match="already exists"):
        replay.validate_scratch(target, candidate=candidate)


@pytest.mark.parametrize("name", ("../outside", "/absolute", "dir/../file", "dir//file", "NUL"))
def test_archive_member_names_are_canonical(name: str) -> None:
    with pytest.raises(replay.HistoricalReplayError, match="noncanonical"):
        replay.archive_member_path(name, directory=False)


def test_archive_extraction_preserves_regular_file_bytes(tmp_path: Path) -> None:
    archive = tmp_path / "source.tar"
    data = b"historical fixture\n"
    with tarfile.open(archive, "w") as stream:
        member = tarfile.TarInfo("source/fixture.txt")
        member.size = len(data)
        stream.addfile(member, io.BytesIO(data))
    dest = tmp_path / "archive"
    replay.extract_archive(archive, dest)
    assert (dest / "source/fixture.txt").read_bytes() == data


def test_junit_requires_exact_selector_counts_and_unique_names(tmp_path: Path) -> None:
    selector = (
        "tests/integration/test_external_pilot_kit.py::"
        "test_built_wheel_retains_bounded_structural_scan_headroom"
    )
    row = (
        '<testcase classname="tests.integration.test_external_pilot_kit" '
        'name="test_built_wheel_retains_bounded_structural_scan_headroom"/>'
    )
    result = tmp_path / "result.xml"
    result.write_text(
        '<testsuites><testsuite tests="1" failures="0" errors="0" skipped="0">'
        f"{row}</testsuite></testsuites>",
        encoding="utf-8",
    )
    assert replay.junit_counts(result, [selector]) == {
        "tests": 1,
        "passed": 1,
        "failure": 0,
        "error": 0,
        "skipped": 0,
    }
    result.write_text(
        '<testsuites><testsuite tests="2" failures="0" errors="0" skipped="0">'
        f"{row}{row}</testsuite></testsuites>",
        encoding="utf-8",
    )
    with pytest.raises(replay.HistoricalReplayError, match="invalid historical test identity"):
        replay.junit_counts(result, [selector])


def test_junit_exact_parameter_identity_does_not_admit_other_cases(tmp_path: Path) -> None:
    selector = "tests/unit/example.py::test_original[case-a]"
    result = tmp_path / "result.xml"
    result.write_text(
        '<testsuites><testsuite tests="1" failures="0" errors="0" skipped="0">'
        '<testcase classname="tests.unit.example" name="test_original[case-a]"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    assert replay.junit_counts(result, [selector], expected_counts={selector: 1})["passed"] == 1
    result.write_text(
        result.read_text(encoding="utf-8").replace("case-a", "case-b"),
        encoding="utf-8",
    )
    with pytest.raises(replay.HistoricalReplayError, match="unexpected"):
        replay.junit_counts(result, [selector], expected_counts={selector: 1})
