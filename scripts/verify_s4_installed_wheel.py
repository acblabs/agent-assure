"""Qualify the reproduced Sprint 4 wheel in its clean installation environment."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from contextlib import chdir
from importlib import import_module, metadata
from pathlib import Path
from typing import Any

# Counts from independent source collection of the protected Sprint 4 tests.
_SUITES = {
    "tests/unit/canonical/test_v1_decision_serialization.py": (
        "canonical/v1_decision_serialization.py",
        38,
    ),
    "tests/unit/policies/test_v1_trust_eligibility.py": ("policies/v1_trust_eligibility.py", 69),
    "tests/unit/release/test_v1_trust_serialization.py": ("release_trust/v1_serialization.py", 23),
    "tests/unit/streaming/test_v1_evidence_completeness.py": (
        "streaming/v1_evidence_completeness.py",
        36,
    ),
    "tests/unit/streaming/test_v1_artifact_io.py": ("streaming/v1_artifact_io.py", 127),
    "tests/unit/statistics/test_v1_fixture_replay.py": ("statistics/v1_fixture_replay.py", 151),
}
_UNICODE_RESOURCES = (
    "streaming/_unicode16_nfc_profile.json",
    "streaming/_unicode16_nfc_license.txt",
)


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _file_sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return "sha256:" + hashlib.file_digest(handle, "sha256").hexdigest()


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1"),
    )


def _module_origin(module: str) -> Path:
    origin = import_module(module).__file__
    if origin is None:
        raise ValueError(f"installed module has no file: {module}")
    return Path(origin).resolve(strict=True)


def _check_installed_files(repo: Path, commit: str, package: Path) -> dict[str, dict[str, str]]:
    paths = tuple(module for module, _ in _SUITES.values())
    origins = {
        source: _module_origin("agent_assure." + source.removesuffix(".py").replace("/", "."))
        for source in paths
    }
    origins.update({source: package / source for source in _UNICODE_RESOURCES})
    evidence = {}
    for source, origin in origins.items():
        expected = package / source
        installed = origin.resolve(strict=True)
        source_path = f"src/agent_assure/{source}"
        if installed != expected:
            raise ValueError(f"installed origin does not match expected package path: {source}")
        data = installed.read_bytes()
        if data != _git(repo, "cat-file", "blob", f"{commit}:{source_path}"):
            raise ValueError(f"installed file differs from the exact source: {source_path}")
        evidence[source_path] = {"installed_path": str(installed), "sha256": _sha256(data)}
    return evidence


def _check_install_report(report: bytes, wheel_sha256: str, version: str) -> None:
    payload = json.loads(report)
    try:
        (installed,) = payload["install"]
        project = installed["metadata"]
        archive_hash = installed["download_info"]["archive_info"]["hashes"]["sha256"]
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("pip report must identify the single installed package archive") from error
    if (
        payload.get("version") != "1"
        or project["name"] != "agent-assure"
        or project["version"] != version
        or "sha256:" + archive_hash != wheel_sha256
    ):
        raise ValueError("pip report does not match the selected wheel and installed version")


def _check_junit(path: Path, suite: str, count: int) -> None:
    root = ET.parse(path).getroot()
    if root.tag != "testsuites" or len(root) != 1 or root[0].tag != "testsuite":
        raise ValueError(f"unexpected JUnit suite inventory: {suite}")
    result = root[0]
    tests = result.findall("testcase")
    expected_classname = suite.removesuffix(".py").replace("/", ".")
    if (
        result.get("tests") != str(count)
        or any(result.get(status) != "0" for status in ("failures", "errors", "skipped"))
        or len(tests) != count
        or len({case.get("name") for case in tests}) != count
        or any(
            not case.get("name")
            or case.get("classname") != expected_classname
            or any(child.tag in {"failure", "error", "skipped"} for child in case)
            for case in tests
        )
    ):
        raise ValueError(f"JUnit must contain exactly {count} distinct successful cases: {suite}")


def qualify(repo: Path, commit: str, wheel: Path, report: Path, out: Path) -> Path:
    repo = repo.resolve(strict=True)
    wheel = wheel.resolve(strict=True)
    report = report.resolve(strict=True)
    out = out.parent.resolve(strict=True) / out.name
    prefix = Path(sys.prefix).resolve()
    if (
        not sys.flags.isolated
        or sys.prefix == sys.base_prefix
        or prefix.is_relative_to(repo)
        or out.is_relative_to(repo)
        or any(Path(entry).resolve().is_relative_to(repo) for entry in sys.path)
    ):
        raise ValueError(
            "qualification requires an isolated virtual environment outside the checkout"
        )

    env = {
        name: value
        for name, value in os.environ.items()
        if not name.upper().startswith(("PYTHON", "PYTEST_"))
    }
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    out.mkdir()
    with tempfile.TemporaryDirectory(prefix="s4-installed-", dir=out.parent) as scratch:
        directory = Path(scratch)
        snapshot = directory / "snapshot"
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                str(repo / "scripts/stage_s4_installed_tests.py"),
                "--repo",
                str(repo),
                "--commit",
                commit,
                "--out",
                str(snapshot),
            ],
            cwd=directory,
            env=env,
            check=True,
        )
        manifest = (snapshot / "snapshot-manifest.json").read_bytes()
        selection = json.loads(manifest)
        tree = _git(repo, "rev-parse", f"{commit}^{{tree}}").decode("ascii").strip()
        if (
            selection["commit"] != commit
            or selection["tree"] != tree
            or selection["test_files"] != list(_SUITES)
            or (snapshot / "src").exists()
            or (snapshot / "agent_assure").exists()
        ):
            raise ValueError("staged snapshot differs from the selected source and suite inventory")
        (out / "snapshot-manifest.json").write_bytes(manifest)
        with chdir(snapshot):
            return _qualify_snapshot(repo, commit, tree, wheel, report, out, directory, env)


def _qualify_publication_writers(
    repo: Path, commit: str, tree: str, out: Path, scratch: Path, env: dict[str, str]
) -> None:
    recorder = "scripts/record_s4_alpha_publication_writers.py"
    runtime = "src/agent_assure/alpha_publication_runtime.py"
    selected = _git(repo, "ls-tree", "--name-only", commit, "--", recorder, runtime)
    if not selected:
        return
    if set(selected.decode("ascii").splitlines()) != {recorder, runtime}:
        raise ValueError("publication writer probe and runtime must be present together")
    script = scratch / Path(recorder).name
    script.write_bytes(_git(repo, "cat-file", "blob", f"{commit}:{recorder}"))
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            str(script),
            "--repo",
            str(repo),
            "--commit",
            commit,
            "--tree",
            tree,
            "--scratch",
            str(scratch),
            "--out",
            str(out / "publication-writers"),
        ],
        cwd=scratch,
        env=env,
        check=True,
    )


def _qualify_snapshot(
    repo: Path,
    commit: str,
    tree: str,
    wheel: Path,
    report: Path,
    out: Path,
    scratch: Path,
    env: dict[str, str],
) -> Path:
    distribution = metadata.distribution("agent-assure")
    package = Path(str(distribution.locate_file("agent_assure"))).resolve(strict=True)
    origin = _module_origin("agent_assure")
    if (
        not package.is_relative_to(Path(sys.prefix).resolve())
        or origin != package / "__init__.py"
        or import_module("agent_assure").__version__ != distribution.version
    ):
        raise ValueError("package identity and origin must match the installed distribution")
    wheel_digest = _file_sha256(wheel)
    install_report = report.read_bytes()
    _check_install_report(install_report, wheel_digest, distribution.version)
    (out / "wheel-install.json").write_bytes(install_report)
    installed_files = _check_installed_files(repo, commit, package)
    suites = {}
    for suite, (_, count) in _SUITES.items():
        junit = out / (Path(suite).stem + ".xml")
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-m",
                "pytest",
                "-c",
                "pytest.ini",
                "-o",
                "pythonpath=",
                "-p",
                "pytest_socket",
                "-p",
                "no:cacheprovider",
                "--fail-on-skip",
                "--basetemp",
                str(scratch / junit.stem),
                "--junitxml",
                str(junit),
                suite,
            ],
            check=True,
            env=env,
        )
        _check_junit(junit, suite, count)
        suites[suite] = {"tests": count, "junit": junit.name, "junit_sha256": _file_sha256(junit)}
    _qualify_publication_writers(repo, commit, tree, out, scratch, env)
    target = out / "installed-qualification.json"
    evidence: dict[str, Any] = {
        "format": "agent-assure-s4-installed-qualification/1",
        "authorization_effect": "none",
        "commit": commit,
        "tree": tree,
        "requirements_lock_sha256": _sha256(
            _git(repo, "cat-file", "blob", f"{commit}:requirements.lock")
        ),
        "wheel_sha256": wheel_digest,
        "wheel_filename": wheel.name,
        "pip_install_report_sha256": _sha256(install_report),
        "snapshot_manifest_sha256": _file_sha256(out / "snapshot-manifest.json"),
        "python": sys.version,
        "interpreter": sys.executable,
        "package_version": distribution.version,
        "package_origin": str(origin),
        "installed_files": installed_files,
        "suites": suites,
    }
    target.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8", newline="\n")
    return target


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--install-report", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        print(qualify(args.repo, args.commit, args.wheel, args.install_report, args.out))
    except (OSError, ValueError, KeyError, ET.ParseError, subprocess.CalledProcessError) as error:
        print(f"Sprint 4 installed wheel qualification: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
