from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

import pytest
import yaml

from scripts import s3e3_test_lanes as lanes

ROOT = Path(__file__).resolve().parents[3]


def test_reviewed_manifest_has_exact_identities_and_unchanged_definitions() -> None:
    manifest = lanes.load_manifest(ROOT)
    manifest.verify_source(ROOT)
    assert len(set(manifest.nodeids)) == len(manifest.nodeids)
    assert all(case.startswith("tests/") for case in manifest.nodeids)
    assert len(manifest.functions) <= len(manifest.nodeids)
    assert all(
        "test_s3e3_development_emission_contract.py" not in case for case in manifest.nodeids
    )
    # Explicit opt-in: do not alter the ordinary suite or the release-check lane.
    assert "--s3e3-development-lane" not in (ROOT / "pytest.ini").read_text(encoding="utf-8")
    assert "--s3e3-development-lane" not in (ROOT / "Makefile").read_text(encoding="utf-8")
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    assert (
        "--s3e3-development-lane" in workflow["jobs"]["dependency-lower-bounds"]["steps"][-1]["run"]
    )


def test_exact_partition_preserves_unknown_or_mixed_contracts() -> None:
    manifest = lanes.load_manifest(ROOT)
    historical = manifest.nodeids[0]
    applicable = "tests/unit/mutation/test_campaign.py::test_unreviewed_workflow"
    remaining, moved = manifest.partition([applicable, historical], [historical])
    assert remaining == (applicable,)
    assert moved == (historical,)
    assert manifest.partition([applicable], []) == ((applicable,), ())
    with pytest.raises(lanes.LaneError, match="absent from collection"):
        manifest.partition([applicable], [historical])
    with pytest.raises(lanes.LaneError, match="duplicate collected test"):
        manifest.partition([applicable, applicable], [])
    function = manifest.functions[0].selector
    with pytest.raises(lanes.LaneError, match="unreviewed parameter"):
        manifest.partition([function + "[unreviewed-parameter]"], [])


def test_expected_inventory_for_whole_suite_shards_and_exact_cases() -> None:
    manifest = lanes.load_manifest(ROOT)
    assert manifest.expected_for_args(ROOT, ROOT, ["tests"]) == tuple(sorted(manifest.nodeids))
    unit = manifest.expected_for_args(ROOT, ROOT, ["tests/unit"])
    integration = manifest.expected_for_args(ROOT, ROOT, ["tests/integration"])
    assert unit and integration
    assert set(unit).isdisjoint(integration)
    assert set(unit + integration) == set(manifest.nodeids)
    first = manifest.functions[0]
    assert manifest.expected_for_args(ROOT, ROOT, [first.selector]) == tuple(sorted(first.nodeids))
    assert manifest.expected_for_args(ROOT, ROOT, [first.nodeids[0]]) == (first.nodeids[0],)
    assert manifest.expected_for_args(ROOT, ROOT, ["tests/unit/governance"]) == ()


def test_reviewed_hash_includes_decorators_and_all_body_text() -> None:
    first = "@pytest.mark.parametrize('x', [1])\ndef test_example(x):\n    assert x"
    assert lanes.function_digest(first, "test_example") == lanes.function_digest(
        first.replace("\n", "\r\n"), "test_example"
    )
    assert lanes.function_digest(first, "test_example") != lanes.function_digest(
        first.replace("[1]", "[2]"), "test_example"
    )
    assert lanes.function_digest(first, "test_example") != lanes.function_digest(
        first.replace("assert x", "assert not x"), "test_example"
    )


def test_manifest_rejects_duplicate_or_malformed_cases(tmp_path: Path) -> None:
    target = tmp_path / lanes.MANIFEST_PATH
    target.parent.mkdir(parents=True)
    original = json.loads((ROOT / lanes.MANIFEST_PATH).read_text(encoding="utf-8"))
    # Remove every other row: the duplicate is independently invalid.
    first = original["functions"][0]
    original["functions"] = [first, first]
    target.write_text(json.dumps(original), encoding="utf-8")
    with pytest.raises(lanes.LaneError, match="duplicate historical selector"):
        lanes.load_manifest(tmp_path)
    original["functions"] = [first]
    first["nodeids"] = ["tests/unreviewed.py::test_unreviewed"]
    target.write_text(json.dumps(original), encoding="utf-8")
    with pytest.raises(lanes.LaneError, match="invalid exact case inventory"):
        lanes.load_manifest(tmp_path)


def test_manifest_binds_current_module_helpers_and_historical_file_bytes(tmp_path: Path) -> None:
    test_file = tmp_path / "tests/unit/test_original.py"
    test_file.parent.mkdir(parents=True)
    definition = "def helper():\n    return True\n\ndef test_original():\n    assert helper()\n"
    test_file.write_bytes(definition.encode("utf-8"))
    selector = "tests/unit/test_original.py::test_original"
    raw = json.loads((ROOT / lanes.MANIFEST_PATH).read_text(encoding="utf-8"))
    digest = sha256(definition.encode("utf-8")).hexdigest()
    raw["functions"] = [
        {
            "selector": selector,
            "nodeids": [selector],
            "function_sha256": lanes.function_digest(definition, "test_original"),
            "historical_file_sha256": digest,
            "current_file_sha256": digest,
            "rationale": "Synthetic test of exact source identity checks.",
        }
    ]
    target = tmp_path / lanes.MANIFEST_PATH
    target.parent.mkdir(parents=True)
    target.write_text(json.dumps(raw), encoding="utf-8")
    manifest = lanes.load_manifest(tmp_path)
    manifest.verify_source(tmp_path)
    manifest.verify_source(tmp_path, historical=True)
    # A current helper edit must not preserve lane eligibility even when
    # the reviewed function's text itself has not changed.
    test_file.write_bytes(definition.replace("return True", "return False").encode("utf-8"))
    with pytest.raises(lanes.LaneError, match="current reviewed module changed"):
        manifest.verify_source(tmp_path)
    with pytest.raises(lanes.LaneError, match="historical test source mismatch"):
        manifest.verify_source(tmp_path, historical=True)
