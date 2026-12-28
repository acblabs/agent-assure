"""Build and compare the exact Sprint 4 wheel and sdist outside the source checkout."""

from __future__ import annotations

import argparse
import filecmp
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

_BUILD_FORMAT = "agent-assure-s4-distribution-build/1"
_REPRODUCTION_FORMAT = "agent-assure-s4-distribution-reproduction/1"
_LOCK = "requirements.lock"
_TOOLS = {"build", "hatchling", "pip", "python", "zlib"}
_MEASURE_TOOLS = """
import importlib.metadata
import json
import platform
import zlib

versions = {name: importlib.metadata.version(name) for name in ('build', 'hatchling', 'pip')}
versions.update(python=platform.python_version(), zlib=zlib.ZLIB_RUNTIME_VERSION)
print(json.dumps(versions))
"""


def _sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _file_sha(path: Path) -> str:
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), *args])


def _require_clean(repo: Path) -> None:
    if _git(repo, "status", "--porcelain=v1", "--untracked-files=all", "--ignored=matching"):
        raise ValueError("build checkout has tracked, untracked or ignored changes")


def _source(repo: Path, commit: str) -> tuple[dict[str, str], tuple[str, str]]:
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
        raise ValueError("select an exact Git commit object ID")
    if _git(repo, "rev-parse", "HEAD^{commit}").decode().strip() != commit:
        raise ValueError("checkout does not match the selected commit")
    if Path(os.fsdecode(_git(repo, "rev-parse", "--show-toplevel").strip())).resolve() != repo:
        raise ValueError("repo must name the root of the checkout")
    if os.environ.get("GITHUB_SHA") != commit:
        raise ValueError("the tested GitHub commit differs from the selected commit")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    if not all(re.fullmatch(r"[1-9][0-9]{0,19}", value) for value in (run_id, attempt)):
        raise ValueError("exact GitHub run ID and attempt are required")
    tree = _git(repo, "rev-parse", f"{commit}^{{tree}}").decode().strip()
    epoch = _git(repo, "show", "-s", "--format=%ct", commit).decode().strip()
    lock = _git(repo, "cat-file", "blob", f"{commit}:{_LOCK}")
    if (repo / _LOCK).read_bytes() != lock:
        raise ValueError("checkout lock bytes differ from the selected commit")
    project = tomllib.loads(_git(repo, "cat-file", "blob", f"{commit}:pyproject.toml").decode())[
        "project"
    ]
    version = project["version"]
    if project["name"] != "agent-assure" or not re.fullmatch(r"[0-9][a-z0-9.+]*", version):
        raise ValueError("unexpected distribution name or version")
    provenance = {
        "commit": commit,
        "tree": tree,
        "run_id": run_id,
        "run_attempt": attempt,
        "source_date_epoch": epoch,
        "requirements_lock_sha256": _sha(lock),
        "version": version,
    }
    names = (f"agent_assure-{version}-py3-none-any.whl", f"agent_assure-{version}.tar.gz")
    return provenance, names


def _new_output(repo: Path, path: Path) -> Path:
    output = path.resolve()
    if output == repo or output.is_relative_to(repo) or repo.is_relative_to(output):
        raise ValueError("output must be outside the source checkout")
    if path.is_symlink() or output.exists() or not output.parent.is_dir():
        raise ValueError("output must be a new directory with an existing parent")
    return output


def _artifact_digests(root: Path, names: tuple[str, str], *reports: str) -> dict[str, str]:
    entries = tuple(root.iterdir())
    if {entry.name for entry in entries} != {*names, *reports} or any(
        entry.is_symlink() or not entry.is_file() for entry in entries
    ):
        raise ValueError("distribution directory must contain only the expected regular files")
    return {name: _file_sha(root / name) for name in names}


def _write_json(path: Path, record: dict[str, object]) -> None:
    path.write_bytes((json.dumps(record, sort_keys=True, indent=2) + "\n").encode())


def _build(repo: Path, commit: str, path: Path, lane: str, wheelhouse: Path | None) -> None:
    _require_clean(repo)
    provenance, names = _source(repo, commit)
    output = _new_output(repo, path)
    environment = os.environ.copy()
    environment.update(
        SOURCE_DATE_EPOCH=provenance["source_date_epoch"],
        TZ="UTC",
        PYTHONDONTWRITEBYTECODE="1",
        PIP_CONFIG_FILE=os.devnull,
    )
    with tempfile.TemporaryDirectory(prefix=".s4-build-", dir=output.parent) as scratch:
        work = Path(scratch)
        target = work / "venv"
        dist = work / "dist"
        subprocess.run([sys.executable, "-I", "-m", "venv", str(target)], check=True)
        executable = target / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        python = [str(executable), "-I", "-B"]
        install = [
            *python,
            "-m",
            "pip",
            "--isolated",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--require-hashes",
            "-r",
            _LOCK,
        ]
        if wheelhouse is not None:
            install += ["--no-index", "--find-links", str(wheelhouse.resolve(strict=True))]
        subprocess.run(install, cwd=repo, env=environment, check=True)
        toolchain = json.loads(subprocess.check_output([*python, "-c", _MEASURE_TOOLS]))
        subprocess.run(
            [*python, "-m", "build", "--no-isolation", "--outdir", str(dist)],
            cwd=repo,
            env=environment,
            check=True,
        )
        artifacts = _artifact_digests(dist, names)
        subprocess.run(
            [*python, "-m", "twine", "check", "--strict", *(str(dist / name) for name in names)],
            cwd=repo,
            env=environment,
            check=True,
        )
        subprocess.run(
            [*python, "scripts/check_wheel_contents.py", "--dist", str(dist)],
            cwd=repo,
            env=environment,
            check=True,
        )
        _require_clean(repo)
        _write_json(
            dist / "build.json",
            {
                **provenance,
                "format": _BUILD_FORMAT,
                "lane": lane,
                "toolchain": toolchain,
                "artifacts": artifacts,
            },
        )
        dist.rename(output)


def _read_build(
    root: Path, provenance: dict[str, str], names: tuple[str, str], lane: str
) -> tuple[dict[str, str], dict[str, str]]:
    artifacts = _artifact_digests(root, names, "build.json")
    record = json.loads((root / "build.json").read_bytes())
    if not isinstance(record, dict):
        raise ValueError(f"build {lane} report must be a JSON object")
    toolchain = record.get("toolchain")
    if (
        not isinstance(toolchain, dict)
        or toolchain.keys() != _TOOLS
        or any(not isinstance(version, str) or not version for version in toolchain.values())
    ):
        raise ValueError(f"build {lane} toolchain is missing expected versions")
    expected = {
        **provenance,
        "format": _BUILD_FORMAT,
        "lane": lane,
        "toolchain": toolchain,
        "artifacts": artifacts,
    }
    if record != expected:
        raise ValueError(f"build {lane} metadata differs from the selected run, source or bytes")
    return artifacts, toolchain


def _compare(repo: Path, commit: str, first: Path, second: Path, path: Path) -> None:
    provenance, names = _source(repo, commit)
    output = _new_output(repo, path)
    if first.samefile(second):
        raise ValueError("two independently populated build directories are required")
    artifacts, toolchain = _read_build(first, provenance, names, "a")
    other_artifacts, other_toolchain = _read_build(second, provenance, names, "b")
    if toolchain != other_toolchain:
        raise ValueError("the clean builds report different toolchains")
    for name in names:
        if artifacts[name] != other_artifacts[name] or not filecmp.cmp(
            first / name, second / name, shallow=False
        ):
            raise ValueError(f"clean-build bytes differ for {name}")
    with tempfile.TemporaryDirectory(prefix=".s4-compare-", dir=output.parent) as scratch:
        verified = Path(scratch) / "dist"
        verified.mkdir()
        for name in names:
            shutil.copyfile(first / name, verified / name)
        if _artifact_digests(verified, names) != artifacts:
            raise ValueError("verified distribution copy differs from the compared bytes")
        builds = {}
        for lane, root in (("a", first), ("b", second)):
            source_report = root / "build.json"
            report = verified / f"build-{lane}.json"
            shutil.copyfile(source_report, report)
            builds[report.name] = _file_sha(report)
        _write_json(
            verified / "reproduction.json",
            {
                **provenance,
                "format": _REPRODUCTION_FORMAT,
                "toolchain": toolchain,
                "artifacts": artifacts,
                "build_reports": builds,
                "reproducible": True,
            },
        )
        verified.rename(output)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build")
    compare = commands.add_parser("compare")
    for command in (build, compare):
        command.add_argument("--repo", type=Path, required=True)
        command.add_argument("--commit", required=True)
        command.add_argument("--out", type=Path, required=True)
    build.add_argument("--lane", required=True, choices=("a", "b"))
    build.add_argument("--wheelhouse", type=Path)
    compare.add_argument("--first", type=Path, required=True)
    compare.add_argument("--second", type=Path, required=True)
    args = parser.parse_args()
    try:
        repo = args.repo.resolve(strict=True)
        if args.command == "build":
            _build(repo, args.commit, args.out, args.lane, args.wheelhouse)
        else:
            _compare(repo, args.commit, args.first, args.second, args.out)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Sprint 4 distribution {args.command}: {error}", file=sys.stderr)
        return 1
    print(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
