"""Opt-in installed-wheel probe for the accepted-D numeric serialization slice.

Run directly as <clean-venv>/python -I <this-file> <fixture-checkout>.
Only the pinned test fixture is read from checkout; both source modules and the
unchanged D statistical-checkpoint schema must come from the installed wheel.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tomllib
from fractions import Fraction
from importlib.metadata import version
from importlib.resources import files
from pathlib import Path

FIXTURE_SHA256 = "sha256:f6569c963cde073f5165fa4255d047bef4765c03c9e7e016fcbf69a0f4a9bfa6"
CHECKPOINT_SCHEMA_SHA256 = "sha256:8b5278db4eb7ff530d16b61b489fc98e6781fc0073ec1b824a9c02cbcbfcba7d"
D = "sha256:" + "ab" * 32


def _digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def installed_probe(checkout: Path) -> dict[str, object]:
    from jsonschema import Draft202012Validator

    from agent_assure.canonical import v1_numbers as numbers
    from agent_assure.canonical.jcs import canonical_bytes
    from agent_assure.schema import v1_statistics
    from agent_assure.statistics import v1_number_serialization as serialization

    checkout = checkout.resolve(strict=True)
    module_paths = [
        Path(module.__file__).resolve(strict=True)
        for module in (numbers, serialization, v1_statistics)
    ]
    assert all(path.is_relative_to(Path(sys.prefix).resolve()) for path in module_paths)
    assert all(not path.is_relative_to(checkout) for path in module_paths)
    assert not Path.cwd().resolve().is_relative_to(checkout)
    project = tomllib.loads((checkout / "pyproject.toml").read_text(encoding="utf-8"))
    selected_version = project["project"]["version"]
    assert selected_version in {"1.0.0a3.dev0", "1.0.0a4"}
    assert version("agent-assure") == selected_version
    fixture_raw = (checkout / "tests/fixtures/v1/numeric/NUM-01A-vectors.json").read_bytes()
    assert _digest(fixture_raw) == FIXTURE_SHA256
    vectors = json.loads(fixture_raw)

    # Resolve the actual unchanged accepted-D nested profile from the wheel.
    schema_raw = (
        files("agent_assure.schema_resources")
        .joinpath("v1.0.0rc1", "statistical-checkpoint.schema.json")
        .read_bytes()
    )
    assert _digest(schema_raw) == CHECKPOINT_SCHEMA_SHA256
    schema = json.loads(schema_raw)
    nested_validator = Draft202012Validator(
        {"$defs": schema["$defs"], "$ref": "#/$defs/StatisticalNumericResult"}
    )
    for numerator, denominator in vectors["accepted_rational_roundtrips"]:
        raw = {"representation": "rational", "numerator": numerator, "denominator": denominator}
        value = numbers.as_fraction(raw, maximum_digits=1024)
        assert numbers.from_fraction(value, maximum_digits=1024).model_dump(mode="json") == raw

    def wire(value: Fraction) -> v1_statistics.V1ExactRational:
        return numbers.from_fraction(value, maximum_digits=1024)

    point = Fraction(-1, 3)
    rounded = numbers.outward_enclosure(
        wire(point), wire(point), wire(Fraction(1, 10)), maximum_digits=1024, maximum_operations=100
    )
    assert numbers.as_fraction(rounded.lower, maximum_digits=1024) == Fraction(-2, 5)
    assert numbers.as_fraction(rounded.upper, maximum_digits=1024) == Fraction(-3, 10)
    margin = Fraction(1)
    exact = margin + Fraction(1, 10**90)
    margin_results = [
        numbers.outward_enclosure(
            wire(exact), wire(exact), wire(q), maximum_digits=1024, maximum_operations=100
        )
        for q in (Fraction(1, 10**6), Fraction(1, 10**92))
    ]
    assert numbers.as_fraction(margin_results[0].lower, maximum_digits=1024) == margin
    assert numbers.as_fraction(margin_results[1].lower, maximum_digits=1024) > margin

    profile = v1_statistics.StatisticalWorkProfile.model_validate(
        {
            "work_profile_digest": D,
            "arithmetic_profile_digest": D,
            "maximum_digits": 1024,
            "maximum_operations": 1000,
            "maximum_precision_bits": 512,
            "maximum_wall_seconds": 10,
            "maximum_memory_bytes": 1_048_576,
        }
    )
    payload = {
        "assurance": "certified_enclosure",
        "lower": rounded.lower.model_dump(mode="json"),
        "upper": rounded.upper.model_dump(mode="json"),
        "algorithm_id": "synthetic-installed-readback/v1",
        "algorithm_version_digest": D,
        "source_digest": FIXTURE_SHA256,
        "protocol_digest": D,
        "arithmetic_profile_digest": D,
        "precision_bits": 128,
        "rounding_policy_digest": D,
        "work_profile_digest": D,
        "work_status": "NUMERIC_RESOLUTION_INSUFFICIENT",
        "platform_dependency_profile_digest": D,
        "randomization_identity_digest": None,
        "enclosure_certificate_digest": D,
    }
    # This is a synthetic asserted data record, not a generated certificate.
    nested_validator.validate(payload)
    result = v1_statistics.StatisticalNumericResult.model_validate(payload)
    raw_result = serialization.serialize_numeric_result(result, expected_profile=profile)
    assert raw_result == canonical_bytes(payload)
    readback = serialization.read_numeric_result(raw_result, expected_profile=profile)
    assert readback.result == result
    assert readback.authorization_effect == "none"
    assert readback.result.work_status == "NUMERIC_RESOLUTION_INSUFFICIENT"
    assert readback.original_sha256 == _digest(raw_result)
    return {
        "status": "passed",
        "installed_package_version": version("agent-assure"),
        "module_paths": [str(path) for path in module_paths],
        "fixture_sha256": FIXTURE_SHA256,
        "checkpoint_schema_sha256": CHECKPOINT_SCHEMA_SHA256,
        "serialized_numeric_value_sha256": readback.original_sha256,
        "numeric_seed_roundtrips": len(vectors["accepted_rational_roundtrips"]),
        "negative_point_enclosure": ["-2/5", "-3/10"],
        "strict_margin": {"coarse": False, "fine": True},
        "authorization_effect": "none",
    }


def test_v1_numeric_clean_installed_wheel() -> None:
    import pytest

    selected = os.environ.get("AGENT_ASSURE_NUMERIC_INSTALLED_PYTHON")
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
