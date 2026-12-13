"""Authenticate genuine v0.7.0 mutation generations for efficacy consumer tests."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from agent_assure.io_limits import load_json_bytes_bounded, read_file_bounded_at

_ROOT = Path(__file__).resolve().parent / "fixtures" / "historical" / "v0.7.0"
_ARCHIVE = "control-efficacy-quickstart-generations"
_PROVENANCE = f"{_ARCHIVE}/provenance.json"
_PROVENANCE_SHA256 = "66e799ba63b11c51bfe6a0180bd6ef8b9bffc827faeae1c66c43ef4460e33388"
_CATALOG = "assurance-mutation-catalog.json"
_NAMES = (
    _CATALOG,
    "assurance-mutation-campaign.json",
    "mutation-campaign-generation-manifest.json",
    "operator-000-evidence-descriptor.json",
    "operator-000-mutated-runset.json",
    "operator-000-mutation-result.json",
)
EfficacyGeneration = Literal["caught", "survived", "source", "suite"]


def write_historical_efficacy_generation(selection: EfficacyGeneration, directory: Path) -> None:
    """Copy every authenticated member of one generation into a new test directory."""
    provenance = read_file_bounded_at(
        _ROOT, _PROVENANCE, max_bytes=16 * 1024, label="historical efficacy generation provenance"
    )
    if provenance.sha256 != _PROVENANCE_SHA256:
        raise ValueError("historical efficacy generation provenance differs")
    inventory = load_json_bytes_bounded(
        provenance.data, max_bytes=16 * 1024, label="historical efficacy generation provenance"
    )
    records = inventory["generations"][selection]
    if set(records) != set(_NAMES):
        raise ValueError("historical efficacy generation member roster differs")

    members = {}
    for name in _NAMES:
        relative_path = (
            "control-efficacy-positive-roots/catalog.json"
            if name == _CATALOG
            else f"{_ARCHIVE}/{selection}/{name}"
        )
        record = records[name]
        contents = read_file_bounded_at(
            _ROOT,
            relative_path,
            max_bytes=512 * 1024,
            label="historical efficacy generation member",
        )
        if (
            relative_path != record["path"]
            or f"sha256:{contents.sha256}" != record["sha256"]
            or len(contents.data) != record["bytes"]
        ):
            raise ValueError(f"historical efficacy generation member differs: {relative_path}")
        members[name] = contents.data

    directory.mkdir(exist_ok=False)
    for name, data in members.items():
        with (directory / name).open("xb") as stream:
            stream.write(data)
