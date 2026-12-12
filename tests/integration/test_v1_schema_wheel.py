"""Preview archives fail closed before the complete 42-model writer exists."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from scripts import check_wheel_contents as wheel_contents
from scripts.schema_versions import (
    PREVIEW_MATRIX_FILENAME,
    PREVIEW_SCHEMA_DIRECTORY,
    preview_resource_archive_paths,
)


def _use_empty_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    required_wheel = wheel_contents.required_archive_paths
    required_sdist = wheel_contents.required_sdist_paths
    monkeypatch.setattr(
        wheel_contents,
        "required_archive_paths",
        lambda: required_wheel(schema_root=tmp_path / "absent-schemas"),
    )
    monkeypatch.setattr(
        wheel_contents,
        "required_sdist_paths",
        lambda: required_sdist(schema_root=tmp_path / "absent-schemas"),
    )


def test_preview_archive_filename_requires_all_42_resources_even_without_source_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_empty_source(tmp_path, monkeypatch)
    matrix_wheel = (
        f"agent_assure/schema_resources/{PREVIEW_SCHEMA_DIRECTORY}/{PREVIEW_MATRIX_FILENAME}"
    )
    matrix_source = f"schemas/{PREVIEW_SCHEMA_DIRECTORY}/{PREVIEW_MATRIX_FILENAME}"
    wheel_resources = preview_resource_archive_paths()
    source_resources = preview_resource_archive_paths(source=True)
    assert len(wheel_resources) == len(source_resources) == 43
    assert wheel_resources.count(matrix_wheel) == source_resources.count(matrix_source) == 1

    # The checkout still has no preview resource tree. A preview archive name
    # alone must force the complete inventory into both archive inspections.
    wheel = tmp_path / "agent_assure-1.0.0a3.dev0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("README.md", "Synthetic archive.\n")
    missing, forbidden = wheel_contents.inspect_wheel(wheel)
    assert set(wheel_resources) <= set(missing)
    assert forbidden == []

    sdist = tmp_path / "agent_assure-1.0.0a3.dev0.tar.gz"
    data = b"Synthetic archive.\n"
    with tarfile.open(sdist, "w:gz") as archive:
        member = tarfile.TarInfo("agent_assure-1.0.0a3.dev0/README.md")
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))
    missing, forbidden = wheel_contents.inspect_sdist(sdist)
    assert set(source_resources) <= set(missing)
    assert forbidden == []


def test_preview_wheel_rejects_extra_resource_even_when_42_are_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_empty_source(tmp_path, monkeypatch)
    wheel = tmp_path / "agent_assure-1.0.0a3.dev0-py3-none-any.whl"
    extra = f"agent_assure/schema_resources/{PREVIEW_SCHEMA_DIRECTORY}/unknown.schema.json"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(extra, "{}\n")
    missing, forbidden = wheel_contents.inspect_wheel(wheel)
    assert preview_resource_archive_paths()[0] in missing
    assert forbidden == [f"{extra} (unexpected preview resource)"]


@pytest.mark.parametrize("source", [False, True])
@pytest.mark.parametrize("alias", [False, True], ids=["ordinary", "portable-alias"])
def test_preview_archive_rejects_extra_empty_resource_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    source: bool,
    alias: bool,
) -> None:
    _use_empty_source(tmp_path, monkeypatch)
    root = "schemas" if source else "agent_assure/schema_resources"
    directory = f"{root}/{PREVIEW_SCHEMA_DIRECTORY}"
    if alias:
        directory = directory.upper()
    extra = f"{directory}/unreviewed/"
    if source:
        sdist = tmp_path / "agent_assure-1.0.0a3.dev0.tar.gz"
        with tarfile.open(sdist, "w:gz") as archive:
            member = tarfile.TarInfo(f"agent_assure-1.0.0a3.dev0/{extra}")
            member.type = tarfile.DIRTYPE
            archive.addfile(member)
        missing, forbidden = wheel_contents.inspect_sdist(sdist)
        required = preview_resource_archive_paths(source=True)
    else:
        wheel = tmp_path / "agent_assure-1.0.0a3.dev0-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            archive.writestr(extra, b"")
        missing, forbidden = wheel_contents.inspect_wheel(wheel)
        required = preview_resource_archive_paths()
    assert set(required) <= set(missing)
    archived_name = extra.rstrip("/") if source else extra
    assert forbidden == [f"{archived_name} (unexpected preview resource)"]
