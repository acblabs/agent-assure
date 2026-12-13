"""Retained historical scaffold bytes for read-only consumer-test setup.

This is not the development scaffold producer. The bytes have their original
historical package version and are never rewritten to impersonate the current
package. Actual scaffold/doctor and version-bound policy tests do not use it.
"""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path

from agent_assure import __version__
from agent_assure.io_limits import load_json_bytes_bounded, read_file_bounded_at
from agent_assure.onboarding.controls_mutation import (
    CONFIG_FILENAME,
    MANAGED_FILENAMES,
    expected_scaffold_files,
    parse_controls_mutation_config,
    scaffold_controls_mutation,
)
from agent_assure.schema.common import LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE

_ROOT = (
    Path(__file__).resolve().parent
    / "fixtures"
    / "historical"
    / "v0.7.0"
    / "controls-mutation-scaffold"
)
_MANIFEST = "scaffold-provenance.json"
_EXPECTED_MANIFEST_SHA256 = (
    "sha256:1e53d2e0c81f9a161dff37a5edd0dacda06f52502975ac813730954288e22e62"
)
_MAX_MANIFEST_BYTES = 16 * 1024
_MAX_MEMBER_BYTES = 16 * 1024
_EXPECTED_SOURCE_BLOBS = {
    "src/agent_assure/onboarding/controls_mutation.py": "cd3d61175264dfc6468c5c35edd3a2e1deb47fd9",
    "src/agent_assure/onboarding/controls_mutation_scaffold.py": (
        "4aaf77addaf0cfc99b218cbeb6ab41818d3b5286"
    ),
    "tests/unit/test_controls_mutation_onboarding.py": "18fcbe73d135a357ab0d4d9bde307c6cd3714f3c",
}


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _digest(data: bytes) -> str:
    return "sha256:" + sha256(data).hexdigest()


def _read(name: str, maximum: int) -> bytes:
    return read_file_bounded_at(
        _ROOT, name, max_bytes=maximum, label="historical scaffold consumer fixture"
    ).data


def scaffold_consumer_fixture_files() -> dict[str, bytes]:
    """Supply genuine tagged bytes only on the adopted development-only lane."""
    if __version__ != LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE:
        return expected_scaffold_files()
    _require(__version__ == "1.0.0a3.dev0", "unexpected historical fixture lane")
    manifest_raw = _read(_MANIFEST, _MAX_MANIFEST_BYTES)
    _require(
        _digest(manifest_raw) == _EXPECTED_MANIFEST_SHA256,
        "historical scaffold manifest differs",
    )
    manifest = load_json_bytes_bounded(manifest_raw, max_bytes=_MAX_MANIFEST_BYTES, label=_MANIFEST)
    _require(
        manifest.get("format") == "agent-assure-historical-scaffold-fixture-provenance/1"
        and manifest.get("authorization_effect") == "none"
        and manifest.get("synthetic_test_fixture_only") is True
        and manifest.get("tag") == "refs/tags/v0.7.0"
        and manifest.get("tag_object") == "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
        and manifest.get("commit") == "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"
        and manifest.get("producer_package_version") == "0.7.0"
        and manifest.get("wheel_filename") == "agent_assure-0.7.0-py3-none-any.whl"
        and manifest.get("source_blobs") == _EXPECTED_SOURCE_BLOBS
        and manifest.get("original_normalized_byte_oracle_matched") is True
        and isinstance(manifest.get("files"), dict)
        and set(manifest["files"]) == set(MANAGED_FILENAMES),
        "historical scaffold fixture provenance differs",
    )
    result: dict[str, bytes] = {}
    for name in MANAGED_FILENAMES:
        data = _read(name, _MAX_MEMBER_BYTES)
        record = manifest["files"][name]
        _require(
            isinstance(record, dict)
            and len(data) == record.get("bytes")
            and _digest(data) == record.get("sha256"),
            "historical scaffold member differs: " + name,
        )
        result[name] = data
    config = parse_controls_mutation_config(result[CONFIG_FILENAME])
    _require(
        config.package_version == "0.7.0"
        and config.suite_path in result
        and config.runset_path in result
        and config.threat_applicability_manifest in result,
        "historical scaffold config does not bind its original input roster",
    )
    return result


def write_scaffold_consumer_fixture(directory: Path) -> None:
    """Materialize exact retained data into a fresh consumer-test directory."""
    if __version__ != LEGACY_UNSUPPORTED_DEVELOPMENT_PACKAGE:
        scaffold_controls_mutation(directory)
        return
    files = scaffold_consumer_fixture_files()
    # Test setup is deliberately not the product's scaffold transaction. The
    # caller owns a new pytest temporary directory; no existing file is edited.
    directory.mkdir(exist_ok=False)
    for name, data in files.items():
        path = directory / name
        with path.open("xb") as stream:
            stream.write(data)
