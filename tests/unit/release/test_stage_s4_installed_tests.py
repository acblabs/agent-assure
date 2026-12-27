"""Coverage for committed-input staging and its failure boundaries."""

from __future__ import annotations

import hashlib
import json
import subprocess
from io import BytesIO
from pathlib import Path
from typing import IO

import pytest

from scripts.stage_s4_installed_tests import _GitObjects, stage

_MATRIX = "schemas/v1.0.0rc1/compatibility-matrix.json"
_EXTRA_SCHEMA = "schemas/v0.7.0/another.schema.json"
_FIXTURE = "tests/fixtures/history/test-vector.txt"
_ORIGINAL = b"committed fixture\r\nline endings matter\r\n"
# Independent oracle for the Sprint 4 installed qualification contract.
_S4_SUITES = (
    "tests/unit/canonical/test_v1_decision_serialization.py",
    "tests/unit/policies/test_v1_trust_eligibility.py",
    "tests/unit/release/test_v1_trust_serialization.py",
    "tests/unit/streaming/test_v1_evidence_completeness.py",
    "tests/unit/streaming/test_v1_artifact_io.py",
    "tests/unit/statistics/test_v1_fixture_replay.py",
)


def _git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    return subprocess.check_output(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "core.autocrlf=false",
            "-c",
            "user.name=Snapshot Fixture",
            "-c",
            "user.email=snapshot-fixture@example.invalid",
            *args,
        ],
        input=data,
    )


def _seed(repo: Path, *, object_format: str = "sha1", omitted: str | None = None) -> str:
    repo.mkdir()
    _git(repo, "init", "--quiet", f"--object-format={object_format}")
    inputs = {
        "pytest.ini": b"[pytest]\n",
        "tests/conftest.py": b"",
        _MATRIX: b'{"committed":true}\n',
        _EXTRA_SCHEMA: b"{}\n",
        _FIXTURE: _ORIGINAL,
        "src/agent_assure/__init__.py": b"raise RuntimeError('source import')\n",
    }
    inputs.update({file: b"def test_selected():\n    assert True\n" for file in _S4_SUITES})
    if omitted is not None:
        del inputs[omitted]
    for name, content in inputs.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    _git(repo, "add", "--all")
    _git(repo, "commit", "--no-gpg-sign", "--quiet", "-m", "fixture")
    return _git(repo, "rev-parse", "HEAD").decode("ascii").strip()


@pytest.mark.parametrize("object_format", ["sha1", "sha256"])
def test_snapshot_stages_all_committed_support_and_ignores_working_tree(
    tmp_path: Path,
    object_format: str,
) -> None:
    repo = tmp_path / "source"
    commit = _seed(repo, object_format=object_format)
    (repo / _MATRIX).unlink()
    (repo / _FIXTURE).write_bytes(b"working-tree changes\n")
    (repo / "tests/fixtures/untracked.txt").write_text("not part of the candidate")
    target = tmp_path / "snapshot"
    manifest = json.loads(stage(repo, commit, target).read_bytes())
    assert manifest["commit"] == commit
    assert manifest["tree"] == _git(repo, "rev-parse", "HEAD^{tree}").decode("ascii").strip()
    assert manifest["test_files"] == list(_S4_SUITES)
    contents = manifest["files_sha256"]
    assert set(contents) == {
        "pytest.ini",
        "tests/conftest.py",
        _MATRIX,
        _EXTRA_SCHEMA,
        _FIXTURE,
        *_S4_SUITES,
    }
    assert (target / _MATRIX).read_bytes() == b'{"committed":true}\n'
    assert (target / _FIXTURE).read_bytes() == _ORIGINAL
    assert not (target / "src").exists()
    assert not (target / "tests/fixtures/untracked.txt").exists()
    for name in contents:
        assert (
            contents[name] == "sha256:" + hashlib.sha256((target / name).read_bytes()).hexdigest()
        )
    with pytest.raises(FileExistsError):
        stage(repo, commit, target)
    assert (target / _FIXTURE).read_bytes() == _ORIGINAL


def test_snapshot_cannot_stage_inside_checkout_from_nested_repo_path(tmp_path: Path) -> None:
    repo = tmp_path / "source"
    commit = _seed(repo)
    target = repo / "snapshot"
    with pytest.raises(ValueError, match="outside the source checkout"):
        stage(repo / "tests", commit, target)
    assert not target.exists()


def test_snapshot_rejects_nonregular_committed_support(tmp_path: Path) -> None:
    repo = tmp_path / "source"
    _seed(repo)
    blob = _git(repo, "hash-object", "-w", "--stdin", data=b"link").decode("ascii").strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},schemas/linked.schema.json")
    _git(repo, "commit", "--no-gpg-sign", "--quiet", "-m", "nonregular fixture")
    commit = _git(repo, "rev-parse", "HEAD").decode("ascii").strip()
    target = tmp_path / "snapshot"
    with pytest.raises(ValueError, match="not a regular Git file"):
        stage(repo, commit, target)
    assert not target.exists()


@pytest.mark.parametrize(
    ("names", "error"),
    [
        pytest.param((b"bad:name.json",), "unsafe snapshot input path", id="unsafe-character"),
        pytest.param((b"control\x1f.json",), "unsafe snapshot input path", id="control-character"),
        pytest.param((b"trailing-dot.",), "unsafe snapshot input path", id="trailing-dot"),
        pytest.param((b"trailing-space ",), "unsafe snapshot input path", id="trailing-space"),
        pytest.param((b"..",), "unsafe snapshot input path", id="parent-component"),
        pytest.param((b".GiT",), "unsafe snapshot input path", id="git-metadata"),
        pytest.param((b"AUX.json",), "unsafe snapshot input path", id="windows-device"),
        pytest.param((b"lpt\xc2\xb9.json",), "unsafe snapshot input path", id="device-digit"),
        pytest.param(
            (b"Schema.json", b"schema.json"),
            "case-insensitive snapshot name collision",
            id="case-collision",
        ),
    ],
)
def test_snapshot_rejects_unsafe_paths_before_creating_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    names: tuple[bytes, ...],
    error: str,
) -> None:
    repo = tmp_path / "source"
    commit = _seed(repo)
    target = tmp_path / "snapshot"
    schemas = _git(repo, "rev-parse", f"{commit}:schemas").decode("ascii").strip()
    blob = bytes.fromhex(_git(repo, "rev-parse", f"{commit}:{_EXTRA_SCHEMA}").decode("ascii"))
    read = _GitObjects.read

    def read_fixture(objects: _GitObjects, oid: str, kind: str) -> bytes:
        raw = read(objects, oid, kind)
        if kind == "tree" and oid == schemas:
            # Supply names directly to the tree walker so host filesystems and
            # Git's index rules cannot reject or normalize the fixtures first.
            raw += b"".join(b"100644 " + name + b"\0" + blob for name in names)
        return raw

    monkeypatch.setattr(_GitObjects, "read", read_fixture)
    with pytest.raises(ValueError, match=error) as failure:
        stage(repo, commit, target)
    for name in names:
        assert repr(f"schemas/{name.decode('utf-8')}") in str(failure.value)
    assert not target.exists()


@pytest.mark.parametrize("omitted", (_MATRIX, *_S4_SUITES))
def test_snapshot_requires_committed_matrix_and_every_suite(tmp_path: Path, omitted: str) -> None:
    repo = tmp_path / "source"
    commit = _seed(repo, omitted=omitted)
    (repo / omitted).parent.mkdir(parents=True, exist_ok=True)
    (repo / omitted).write_bytes(b"untracked substitute\n")
    target = tmp_path / "snapshot"
    with pytest.raises(ValueError, match="missing committed snapshot inputs") as error:
        stage(repo, commit, target)
    assert omitted in str(error.value)
    assert not target.exists()


def test_snapshot_rejects_legacy_width_prefix_of_sha256_commit(tmp_path: Path) -> None:
    repo = tmp_path / "source"
    commit = _seed(repo, object_format="sha256")
    target = tmp_path / "snapshot"
    with pytest.raises(ValueError, match="exact full Git commit object ID"):
        stage(repo, commit[:40], target)
    assert not target.exists()


def test_snapshot_rejects_full_tag_object_id(tmp_path: Path) -> None:
    repo = tmp_path / "source"
    _seed(repo)
    _git(repo, "tag", "--annotate", "--no-sign", "--message", "annotated fixture", "fixture")
    tag = _git(repo, "rev-parse", "refs/tags/fixture").decode("ascii").strip()
    target = tmp_path / "snapshot"
    with pytest.raises(ValueError, match="exact commit object"):
        stage(repo, tag, target)
    assert not target.exists()


@pytest.mark.parametrize("object_type", ["commit", "tree", "blob"])
def test_snapshot_withholds_manifest_on_git_object_digest_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    object_type: str,
) -> None:
    repo = tmp_path / "source"
    commit = _seed(repo)
    target = tmp_path / "snapshot"
    copy = _GitObjects.copy

    def copy_fixture(objects: _GitObjects, oid: str, kind: str, output: IO[bytes]) -> str:
        if kind == object_type:
            raw = _git(repo, "cat-file", kind, oid)
            header = f"{oid} {kind} {len(raw)}\n".encode("ascii")
            different_bytes = bytes([raw[0] ^ 1]) + raw[1:]
            response = BytesIO(header + different_bytes + b"\n")
            objects = _GitObjects(BytesIO(), response, objects.algorithm)
        return copy(objects, oid, kind, output)

    monkeypatch.setattr(_GitObjects, "copy", copy_fixture)
    with pytest.raises(ValueError, match=f"Git {object_type} object digest mismatch"):
        stage(repo, commit, target)
    assert not (target / "snapshot-manifest.json").exists()
