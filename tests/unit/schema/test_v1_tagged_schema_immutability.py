"""The preview schema directory cannot redefine a tagged legacy snapshot."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from scripts import check_tagged_schema_immutability as tag_guard
from scripts.check_tagged_schema_immutability import check_tagged_schema_immutability


def _git(repo: Path, *args: str) -> None:
    completed = subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, check=False, timeout=30
    )
    assert completed.returncode == 0, completed.stderr


def test_preview_candidate_does_not_unfreeze_tagged_legacy_bytes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    legacy = repo / "schemas" / "v0.6.6" / "legacy.schema.json"
    preview = repo / "schemas" / "v1.0.0rc1" / "new.schema.json"
    legacy.parent.mkdir(parents=True)
    preview.parent.mkdir(parents=True)
    legacy.write_bytes(b'{"type":"object"}\n')
    preview.write_bytes(b'{"type":"string"}\n')
    _git(repo, "init")
    _git(repo, "config", "user.name", "Schema Test")
    _git(repo, "config", "user.email", "schema-test@example.invalid")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "legacy and preview schemas")
    _git(repo, "tag", "v0.7.0")

    initial = check_tagged_schema_immutability(repo_root=repo, schema_root=repo / "schemas")
    assert initial.failures == ()
    assert initial.protected_releases == ("v0.7.0 -> v0.6.6",)
    assert initial.unprotected_versions == ("v1.0.0rc1",)

    preview.write_bytes(b'{"type":"integer"}\n')
    preview_change = check_tagged_schema_immutability(repo_root=repo, schema_root=repo / "schemas")
    assert preview_change.failures == ()
    assert preview_change.unprotected_versions == ("v1.0.0rc1",)

    legacy.write_bytes(b'{"type":"boolean"}\n')
    legacy_change = check_tagged_schema_immutability(repo_root=repo, schema_root=repo / "schemas")
    assert legacy_change.failures == (
        "released schema drift from v0.7.0: schemas/v0.6.6/legacy.schema.json",
    )


def _preview_checkout(repo: Path, *, version: str = "1.0.0a3.dev0") -> list[str]:
    package_text = f'__version__ = "{version}"\nSCHEMA_VERSION = "0.6.6"\n'
    files = {
        "pyproject.toml": f'[project]\nversion = "{version}"\n'.encode(),
        "src/agent_assure/__init__.py": package_text.encode(),
        "src/agent_assure/schema/base.py": b'SCHEMA_VERSION = "0.6.6"\n',
        "src/agent_assure/schema/v1_base.py": b'V1_WRITER_SCHEMA_VERSION: Final = "1.0.0rc1"\n',
        "schemas/v0.6.6/legacy.schema.json": b'{"type":"object"}\n',
        "schemas/v1.0.0rc1/preview.schema.json": b'{"type":"string"}\n',
    }
    for relative, original in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(original)
    return ["--repo-root", str(repo), "--require-release-tags"]


def _mock_git_tag_reads(
    monkeypatch: pytest.MonkeyPatch,
    repo: Path,
    *,
    tag_names: bytes = b"v0.7.0\n",
    working_blob: bytes = b"a" * 40,
) -> None:
    relative = "schemas/v0.6.6/legacy.schema.json"
    replies = {
        ("rev-parse", "--show-toplevel"): str(repo).encode("utf-8") + b"\n",
        ("tag", "--list", "v*"): tag_names,
        ("ls-tree", "-r", "-z", "refs/tags/v0.7.0", "--", "schemas/v0.6.6"): (
            b"100644 blob " + b"a" * 40 + b"\t" + relative.encode("ascii") + b"\0"
        ),
        ("hash-object", f"--path={relative}", str(repo / relative)): working_blob + b"\n",
    }

    def read(repo_root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
        assert repo_root == repo
        return subprocess.CompletedProcess(args, 0, replies[args], b"")

    monkeypatch.setattr(tag_guard, "_git", read)


@pytest.mark.parametrize("version", ["1.0.0a3.dev0", "1.0.0a4"])
def test_strict_cli_exempts_only_the_selected_preview_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    version: str,
) -> None:
    repo = tmp_path.resolve()
    args = _preview_checkout(repo, version=version)
    _mock_git_tag_reads(monkeypatch, repo)

    assert tag_guard.main(args) == 0
    assert "unprotected schema candidates: v1.0.0rc1" in capsys.readouterr().out

    extra = repo / "schemas" / "v2.0.0" / "unexpected.schema.json"
    extra.parent.mkdir()
    extra.write_bytes(b"{}\n")
    assert tag_guard.main(args) == 1
    assert "have no local tag baseline: v2.0.0\n" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("path", "contents"),
    [
        ("pyproject.toml", b'[project]\nversion = "0.7.0"\n'),
        ("pyproject.toml", b'[project]\nversion = "1.0.0a4"\n'),
        ("pyproject.toml", b'[project]\nversion = "1.0.0a5"\n'),
        (
            "src/agent_assure/__init__.py",
            b'__version__ = "0.7.0"\nSCHEMA_VERSION = "0.6.6"\n',
        ),
        (
            "src/agent_assure/__init__.py",
            b'__version__ = "1.0.0a3.dev0"\nSCHEMA_VERSION = "0.6.5"\n',
        ),
        (
            "src/agent_assure/schema/v1_base.py",
            b'V1_WRITER_SCHEMA_VERSION: Final = "1.0.0rc2"\n',
        ),
        ("src/agent_assure/schema/v1_base.py", b"invalid syntax:\n"),
    ],
)
def test_strict_cli_requires_exact_preview_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    path: str,
    contents: bytes,
) -> None:
    repo = tmp_path.resolve()
    args = _preview_checkout(repo)
    _mock_git_tag_reads(monkeypatch, repo)
    (repo / path).write_bytes(contents)

    assert tag_guard.main(args) == 1
    assert "have no local tag baseline: v1.0.0rc1\n" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("tag_names", "working_blob", "reason"),
    [
        (b"v0.7.0\nv1.0.0a3\n", b"a" * 40, "have no local tag baseline: v1.0.0rc1"),
        (b"v0.7.0\nv1.0.0a4\n", b"a" * 40, "have no local tag baseline: v1.0.0rc1"),
        (
            b"v0.7.0\n",
            b"b" * 40,
            "released schema drift from v0.7.0: schemas/v0.6.6/legacy.schema.json",
        ),
    ],
)
def test_strict_cli_preserves_tagged_boundaries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tag_names: bytes,
    working_blob: bytes,
    reason: str,
) -> None:
    repo = tmp_path.resolve()
    args = _preview_checkout(repo)
    _mock_git_tag_reads(monkeypatch, repo, tag_names=tag_names, working_blob=working_blob)

    assert tag_guard.main(args) == 1
    assert reason in capsys.readouterr().err
