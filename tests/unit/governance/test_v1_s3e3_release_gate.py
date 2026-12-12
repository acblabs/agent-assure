"""Synthetic structural checks for the isolated historical release route."""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

import pytest

from scripts import replay_s3e3_release_gate as gate


def options(tmp_path: Path, **changes: object) -> argparse.Namespace:
    values: dict[str, object] = {
        "python_version": gate.selected_python(),
        "scratch": tmp_path / "new-scratch",
        "hosted_ci": False,
        "source_only": True,
        "allow_index": False,
        "wheelhouse": None,
    }
    values.update(changes)
    return argparse.Namespace(**values)


def tree_row(name: str, raw: bytes, *, mode: str = "100644", kind: str = "blob") -> bytes:
    oid = hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()
    return f"{mode} {kind} {oid} {len(raw)}\t{name}\0".encode()


def refs() -> str:
    return "\n".join(f"{oid} refs/tags/{tag}" for tag, oid in gate.RELEASE_REFS.items()) + "\n"


def test_exact_source_only_profile_has_no_dependency_or_gate_options(tmp_path: Path) -> None:
    gate.validate_options(options(tmp_path))
    with pytest.raises(gate.ReleaseGateError, match="source-only"):
        gate.validate_options(options(tmp_path, allow_index=True))
    with pytest.raises(gate.ReleaseGateError, match="source-only"):
        gate.validate_options(options(tmp_path, wheelhouse=tmp_path))
    with pytest.raises(gate.ReleaseGateError, match="hosted CI"):
        gate.validate_options(options(tmp_path, source_only=False, allow_index=True))


def test_original_four_matrix_identities_and_exact_python_binding(tmp_path: Path) -> None:
    assert gate.PYTHON_VERSIONS == ("3.11", "3.12", "3.13", "3.14")
    other = next(x for x in gate.PYTHON_VERSIONS if x != gate.selected_python())
    with pytest.raises(gate.ReleaseGateError, match="Python matrix identity"):
        gate.validate_options(options(tmp_path, python_version=other))


def test_hosted_dependency_sources_are_explicit_and_exclusive(tmp_path: Path) -> None:
    with pytest.raises(gate.ReleaseGateError, match="exactly one dependency source"):
        gate.validate_options(options(tmp_path, source_only=False, hosted_ci=True))
    with pytest.raises(gate.ReleaseGateError, match="exactly one dependency source"):
        gate.validate_options(
            options(
                tmp_path, source_only=False, hosted_ci=True, allow_index=True, wheelhouse=tmp_path
            )
        )


def test_unchanged_gate_commands_and_nonrelease_evidence_constants(tmp_path: Path) -> None:
    python = tmp_path / "venv" / "bin" / "python"
    make, golden = gate.gate_commands("/usr/bin/make", python)
    assert make == ["/usr/bin/make", "release-check"]
    assert golden == [str(python), "scripts/update_golden.py"]
    assert gate.TAG == "v0.7.0"
    assert gate.TAG_OBJECT == "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
    assert gate.TAG_COMMIT == "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"
    assert gate.LOCAL_SECONDS == 1800
    assert gate.HOSTED_SECONDS < 180 * 60


def test_exact_tree_bytes_verified_without_git_filters(tmp_path: Path) -> None:
    left, right = b"one\n", b"two\n"
    (tmp_path / "left.txt").write_bytes(left)
    (tmp_path / "right.txt").write_bytes(right)
    tree = gate.parse_tree(tree_row("left.txt", left) + tree_row("right.txt", right))
    verified = gate.verify_tree(tmp_path, tree)
    assert verified["members"] == 2 and verified["bytes"] == len(left) + len(right)
    assert verified == gate.verify_tree(tmp_path, tree)
    (tmp_path / "right.txt").write_bytes(b"new\n")
    with pytest.raises(gate.ReleaseGateError, match="checkout bytes differ"):
        gate.verify_tree(tmp_path, tree)


def test_tree_metadata_requires_exact_regular_unique_members() -> None:
    datum = tree_row("one.txt", b"one")
    with pytest.raises(gate.ReleaseGateError, match="invalid Git tree"):
        gate.parse_tree(datum[:-1])
    with pytest.raises(gate.ReleaseGateError, match="duplicate"):
        gate.parse_tree(datum + datum)
    with pytest.raises(gate.ReleaseGateError, match="nonregular"):
        gate.parse_tree(tree_row("two.txt", b"two", kind="tree"))


def test_all_release_refs_not_only_selected_tag_are_pinned() -> None:
    assert gate.validate_release_refs(refs()) == gate.RELEASE_REFS
    missing = "\n".join(row for row in refs().splitlines() if "v0.6.5" not in row)
    with pytest.raises(gate.ReleaseGateError, match="tag roster differs"):
        gate.validate_release_refs(missing)
    changed = refs().replace(gate.TAG_OBJECT, "1" * 40)
    with pytest.raises(gate.ReleaseGateError, match="tag roster differs"):
        gate.validate_release_refs(changed)


def test_current_frozen_snapshot_is_content_sensitive(tmp_path: Path) -> None:
    (tmp_path / "schemas").mkdir()
    (tmp_path / "schemas" / "original.json").write_text("{}\n", encoding="utf-8")
    before = gate.frozen_snapshot(tmp_path)
    assert before["members"] == 1
    assert before == gate.frozen_snapshot(tmp_path)
    (tmp_path / "schemas" / "original.json").write_text("[]\n", encoding="utf-8")
    assert before != gate.frozen_snapshot(tmp_path)


def test_owned_output_and_git_object_inventory_bounds(tmp_path: Path) -> None:
    (tmp_path / "ordinary.txt").write_bytes(b"example")
    assert gate.owned_bytes(tmp_path) == 7
    gate.verify_git_size("size: 1024\nsize-pack: 2048\n")
    with pytest.raises(gate.ReleaseGateError, match="clone bound"):
        gate.verify_git_size(f"size: {gate.MAX_GIT_BYTES}\nsize-pack: 0\n")
    with pytest.raises(gate.ReleaseGateError, match="inventory differs"):
        gate.verify_git_size("size: unknown\nsize-pack: 0\n")


def test_isolated_environment_has_only_exact_local_git_paths_and_no_caller_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-sentinel")
    monkeypatch.setenv("PIP_INDEX_URL", "synthetic-index-sentinel")
    monkeypatch.setenv("PYTHONPATH", "synthetic-import-sentinel")
    env = gate.release_environment(tmp_path)
    assert env["GIT_CONFIG_COUNT"] == "2"
    assert env["GIT_CONFIG_KEY_0"] == env["GIT_CONFIG_KEY_1"] == "safe.directory"
    assert env["GIT_CONFIG_VALUE_0"] == gate.ROOT.as_posix()
    assert env["GIT_CONFIG_VALUE_1"] == (gate.ROOT / ".git").as_posix()
    assert env["GIT_ALLOW_PROTOCOL"] == "file"
    assert env["PIP_NO_INDEX"] == "1"
    assert all(k not in env for k in ("GITHUB_TOKEN", "PIP_INDEX_URL", "PYTHONPATH"))


def test_step_observes_real_exit_and_log_identity(tmp_path: Path) -> None:
    evidence: dict[str, object] = {"steps": []}
    steps = gate.Steps(tmp_path, evidence, hosted=False)
    log = steps.run(
        "ordinary",
        [sys.executable, "-I", "-B", "-c", "print('ready')"],
        cwd=tmp_path,
        env={},
        timeout=15,
    )
    assert log.read_text().strip() == "ready"
    with pytest.raises(gate.ReleaseGateError, match="failed with exit 2"):
        steps.run(
            "nonzero",
            [sys.executable, "-I", "-B", "-c", "raise SystemExit(2)"],
            cwd=tmp_path,
            env={},
            timeout=15,
        )
    assert steps.steps[0]["exit"] == 0
    assert steps.steps[1]["exit"] == 2
    assert steps.steps[0]["log_sha256"] == "sha256:" + hashlib.sha256(log.read_bytes()).hexdigest()
