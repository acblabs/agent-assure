"""Replay pinned v0.7.0 contract tests in an isolated historical environment.

This is a local/CI historical oracle, not development-package coverage or release
qualification. Only the explicit synthetic contract selectors below are admitted.
The test phase is offline; dependency downloads require explicit opt-in.
"""

from __future__ import annotations

import argparse
import email.parser
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tomllib
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import s3e3_test_lanes  # noqa: E402

TAG = "v0.7.0"
# ADR 0016, Verified Git baseline. Neither value is inferred from HEAD.
TAG_OBJECT = "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
TAG_COMMIT = "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"
VERSION = "0.7.0"
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 10_000
MAX_LOG_BYTES = 16 * 1024 * 1024
MAX_WHEEL_BYTES = 32 * 1024 * 1024

# Replay the tag's full demos and installed-demo timing bound on their verified
# Ubuntu runner. Windows checks the remaining exact inventory including UNC.
UBUNTU_REVIEWED_CASES = (
    "tests/integration/test_demo_assure_the_assurance.py::"
    "test_assure_demo_blocks_parent_network_and_invalidates_stale_success",
    "tests/integration/test_demo_assure_the_assurance.py::"
    "test_assure_the_assurance_demo_is_offline_portable_and_rejects_substitution",
    "tests/unit/release/test_smoke_install_wheel.py::"
    "test_installed_evidence_sensitivity_demo_assertion_validates_demo",
)

# Full files here are synthetic, local contract tests from the pinned tree.
# The headroom check is admitted only as its exact function, not the pilot flow.
SELECTOR_COUNTS = {
    "tests/unit/schema/test_sensitivity_schema.py": 52,
    "tests/unit/test_sensitivity_comparison.py": 3,
    "tests/unit/controls/test_control_efficacy.py": 55,
    "tests/integration/test_mutation_campaign_goldens.py": 2,
    "tests/unit/mutation/test_campaign.py": 42,
    "tests/unit/mutation/test_execution.py": 78,
    "tests/unit/graph/test_graph_projection.py": 64,
    "tests/unit/schema/test_v062_semantic_validation.py": 2,
    "tests/unit/test_control_efficacy_packet_ci.py": 53,
    "tests/unit/test_control_efficacy_strict_ci.py": 37,
    "tests/unit/study/test_readiness.py": 36,
    "tests/unit/docs/test_evidence_carrying_releases.py": 1,
    "tests/integration/test_external_pilot_kit.py::"
    "test_built_wheel_retains_bounded_structural_scan_headroom": 1,
    "tests/integration/test_control_efficacy_cli.py::"
    "test_controls_efficacy_public_cli_and_ci_block_a_required_survivor": 1,
    "tests/integration/test_control_efficacy_cli.py::"
    "test_packet_cli_binds_config_profile_and_ci_rejects_a_forged_embedded_pass": 1,
    **dict.fromkeys(UBUNTU_REVIEWED_CASES, 1),
}
DEFAULT_SELECTORS = tuple(SELECTOR_COUNTS)[:4]


class HistoricalReplayError(RuntimeError):
    """Historical replay could not establish its exact local result."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise HistoricalReplayError(message)


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            hasher.update(chunk)
    return "sha256:" + hasher.hexdigest()


def reject_link_chain(path: Path) -> None:
    for entry in (*reversed(path.parents), path):
        info = entry.lstat()
        require(
            not stat.S_ISLNK(info.st_mode) and not (getattr(info, "st_file_attributes", 0) & 0x400),
            f"symbolic link or reparse point in scratch path: {entry}",
        )


def validate_scratch(path: Path, *, candidate: Path = ROOT) -> Path:
    require(path.is_absolute(), "scratch must be an absolute path")
    require(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", path.name) is not None
        and not path.name.endswith("."),
        "scratch requires a simple unique directory name",
    )
    reject_link_chain(path.parent)
    require(path.parent.is_dir(), "scratch parent must be an existing directory")
    result = path.parent.resolve(strict=True) / path.name
    require(not result.exists() and not result.is_symlink(), "scratch already exists")
    require(
        not result.is_relative_to(candidate.resolve())
        and not candidate.resolve().is_relative_to(result),
        "scratch must be outside the candidate repository",
    )
    return result


def validate_selectors(selectors: list[str]) -> list[str]:
    chosen = selectors or list(DEFAULT_SELECTORS)
    require(len(set(chosen)) == len(chosen), "duplicate historical selector")
    require(
        all(selector in SELECTOR_COUNTS for selector in chosen),
        "selector is outside the explicitly reviewed local contract allowlist",
    )
    return chosen


def archive_member_path(name: str, *, directory: bool) -> PurePosixPath:
    canonical = name.removesuffix("/") if directory else name
    member = PurePosixPath(canonical)
    require(
        bool(member.parts)
        and not member.is_absolute()
        and member.as_posix() == canonical
        and all(
            part not in {".", ".."}
            and not part.endswith((".", " "))
            and not any(c in part for c in ':\\?*<>|"')
            and not any(ord(c) < 32 for c in part)
            and re.fullmatch(r"(?i)(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", part) is None
            for part in member.parts
        ),
        f"noncanonical archive member: {name!r}",
    )
    return member


def extract_archive(archive: Path, destination: Path) -> None:
    require(archive.stat().st_size <= MAX_ARCHIVE_BYTES, "historical archive too large")
    destination.mkdir(mode=0o700, exist_ok=False)
    seen: set[str] = set()
    total = 0
    with tarfile.open(archive, mode="r:") as stream:
        for info in stream:
            require(info.isdir() or info.isfile(), "unsupported archive member type")
            member = archive_member_path(info.name, directory=info.isdir())
            identity = member.as_posix().casefold()
            require(identity not in seen, "duplicate archive member")
            seen.add(identity)
            require(len(seen) <= MAX_ARCHIVE_MEMBERS, "archive member bound exceeded")
            target = destination.joinpath(*member.parts)
            if info.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            require(0 <= info.size <= MAX_MEMBER_BYTES, "archive member size bound exceeded")
            total += info.size
            require(total <= MAX_ARCHIVE_BYTES, "archive expansion bound exceeded")
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            payload = stream.extractfile(info)
            require(payload is not None, "archive member cannot be read")
            if payload is None:  # Narrow the type without depending on assertions.
                raise HistoricalReplayError("archive member cannot be read")
            with payload, target.open("xb") as output:
                data = payload.read(MAX_MEMBER_BYTES + 1)
                require(len(data) == info.size, "archive member size mismatch")
                output.write(data)
            target.chmod(0o700 if info.mode & 0o111 else 0o600)


def local_environment(scratch: Path, scripts: Path | None = None) -> dict[str, str]:
    # No caller PYTHONPATH/PYTEST_ADDOPTS, credentials, update-golden flags or
    # package index configuration crosses the test boundary.
    env = {
        key: os.environ[key]
        for key in ("SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL")
        if key in os.environ
    }
    search = [
        item
        for item in os.environ.get("PATH", "").split(os.pathsep)
        if item and Path(item).is_absolute() and not Path(item).resolve().is_relative_to(ROOT)
    ]
    if scripts is not None:
        search.insert(0, str(scripts))
    env.update(
        PATH=os.pathsep.join(search),
        HOME=str(scratch / "home"),
        USERPROFILE=str(scratch / "home"),
        APPDATA=str(scratch / "home"),
        LOCALAPPDATA=str(scratch / "home"),
        TEMP=str(scratch / "temp"),
        TMP=str(scratch / "temp"),
        TMPDIR=str(scratch / "temp"),
        PYTHONNOUSERSITE="1",
        PYTHONDONTWRITEBYTECODE="1",
        PIP_NO_INPUT="1",
        PIP_CONFIG_FILE=os.devnull,
        PIP_DISABLE_PIP_VERSION_CHECK="1",
        PIP_NO_INDEX="1",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_COUNT="1",
        GIT_CONFIG_KEY_0="safe.directory",
        GIT_CONFIG_VALUE_0=ROOT.as_posix(),
        GIT_ATTR_NOSYSTEM="1",
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_TERMINAL_PROMPT="0",
        COVERAGE_FILE=str(scratch / "historical-coverage-not-permitted"),
        HYPOTHESIS_STORAGE_DIRECTORY=str(scratch / "hypothesis"),
    )
    return env


def run_step(
    command: list[str],
    *,
    name: str,
    scratch: Path,
    cwd: Path,
    env: dict[str, str],
    evidence: dict[str, Any],
    timeout: int = 600,
    check: bool = True,
) -> tuple[int, Path]:
    log = scratch / f"{name}.log"
    record: dict[str, Any] = {"name": name, "command": command, "timeout_seconds": timeout}
    evidence["steps"].append(record)
    try:
        with log.open("xb") as stream:
            result = subprocess.run(
                command,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stream,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
    except subprocess.TimeoutExpired as exc:
        record["timeout"] = True
        raise HistoricalReplayError(f"{name} timed out; see {log}") from exc
    finally:
        if log.is_file():
            record["log_bytes"] = log.stat().st_size
            if log.stat().st_size <= MAX_LOG_BYTES:
                record["log_sha256"] = digest(log)
    require(log.stat().st_size <= MAX_LOG_BYTES, f"{name} log exceeded limit")
    record["exit"] = result.returncode
    if check:
        require(result.returncode == 0, f"{name} failed with exit {result.returncode}; see {log}")
    return result.returncode, log


_VERIFY_IMPORT = r"""
from importlib.metadata import distribution
from pathlib import Path
import json, sys
import agent_assure

def verify_import(venv, candidate, source):
    package = Path(agent_assure.__file__).resolve(strict=True)
    dist = distribution("agent-assure")
    distribution_package = Path(dist.locate_file("agent_assure/__init__.py")).resolve(strict=True)
    if (dist.version != "0.7.0" or agent_assure.__version__ != "0.7.0"
            or agent_assure.SCHEMA_VERSION != "0.6.6"
            or package != distribution_package or Path(sys.prefix).resolve() != venv
            or not package.is_relative_to(venv)
            or package.is_relative_to(candidate) or package.is_relative_to(source)):
        raise RuntimeError("historical installed package identity mismatch")
    print(json.dumps({"metadata_version": dist.version, "import_version": agent_assure.__version__,
                      "schema_version": agent_assure.SCHEMA_VERSION, "package": str(package),
                      "venv": str(venv)}, sort_keys=True), flush=True)
    return package.parent

venv, candidate, source = (Path(x).resolve(strict=True) for x in sys.argv[1:4])
package_root = verify_import(venv, candidate, source)
"""

_RUN_TESTS = (
    _VERIFY_IMPORT
    + r"""
import pytest
sys.path.insert(0, str(source))  # Historical test helpers, not src/ or the candidate.
exit_code = pytest.main(["--import-mode=importlib", "--disable-socket", "--no-cov",
                         "-p", "no:cacheprovider", "-ra", "--tb=short",
                         "--junitxml=" + sys.argv[4], "--basetemp", sys.argv[5], *sys.argv[6:]])
verify_import(venv, candidate, source)
for name, module in list(sys.modules.items()):
    if name == "agent_assure" or name.startswith("agent_assure."):
        path = getattr(module, "__file__", None)
        if path is not None and not Path(path).resolve().is_relative_to(package_root):
            raise RuntimeError("historical test imported non-wheel package module: " + name)
raise SystemExit(int(exit_code))
"""
)

_VERIFY_BUILD_TOOLS = r"""
from importlib.metadata import version
from pathlib import Path
import json, os, re, sys
lock = Path(sys.argv[1]).read_text(encoding="utf-8")
names = ["build", "hatchling", "packaging", "pathspec", "pluggy", "pyproject-hooks",
         "trove-classifiers"]
if os.name == "nt":
    names.append("colorama")
observed = {}
for name in names:
    matches = re.findall(r"(?m)^" + re.escape(name) + r"==([^\s\\]+)", lock)
    actual = version(name)
    if matches != [actual]:
        raise RuntimeError("historical build-tool lock mismatch: " + name)
    observed[name] = actual
print(json.dumps({"interpreter": sys.executable, "python_version": sys.version,
                  "versions": observed}, sort_keys=True))
"""


def wheel_identity(wheel: Path) -> dict[str, Any]:
    require(wheel.name == "agent_assure-0.7.0-py3-none-any.whl", "historical wheel name mismatch")
    require(wheel.stat().st_size <= MAX_WHEEL_BYTES, "historical wheel too large")
    with zipfile.ZipFile(wheel) as archive:
        info = archive.getinfo("agent_assure-0.7.0.dist-info/METADATA")
        require(info.file_size <= MAX_MEMBER_BYTES, "wheel metadata too large")
        metadata = email.parser.BytesParser().parsebytes(archive.read(info))
        require(metadata.get("Name") == "agent-assure", "wheel distribution name mismatch")
        require(metadata.get("Version") == VERSION, "wheel distribution version mismatch")
        init = archive.getinfo("agent_assure/__init__.py")
        require(init.file_size <= MAX_MEMBER_BYTES, "wheel initializer too large")
        text = archive.read(init).decode("utf-8")
        require(
            re.findall(r'(?m)^__version__ = "([^"\r\n]+)"$', text) == [VERSION],
            "wheel package version mismatch",
        )
        require(
            re.findall(r'(?m)^SCHEMA_VERSION = "([^"\r\n]+)"$', text) == ["0.6.6"],
            "wheel writer schema mismatch",
        )
    return {
        "name": wheel.name,
        "bytes": wheel.stat().st_size,
        "sha256": digest(wheel),
        "metadata_version": VERSION,
        "package_version": VERSION,
        "schema_version": "0.6.6",
    }


def selector_matches(classname: str, name: str, selector: str) -> bool:
    path, _, function = selector.partition("::")
    module = path.removesuffix(".py").replace("/", ".")
    if function:
        return classname == module and name == function
    return classname == module or classname.startswith(module + ".")


def junit_counts(
    path: Path, selectors: list[str], *, expected_counts: dict[str, int] | None = None
) -> dict[str, int]:
    require(path.stat().st_size <= MAX_LOG_BYTES, "historical JUnit exceeded size bound")
    tree = ET.parse(path).getroot()
    suites = [tree] if tree.tag == "testsuite" else tree.findall("testsuite")
    require(len(suites) == 1, "historical JUnit must contain one test suite")
    suite = suites[0]
    counts: Counter[str] = Counter()
    selected: Counter[str] = Counter()
    seen: set[tuple[str, str]] = set()
    for row in suite.findall("testcase"):
        classname, name = row.get("classname", ""), row.get("name", "")
        identity = (classname, name)
        require(
            bool(classname and name) and identity not in seen, "invalid historical test identity"
        )
        seen.add(identity)
        matches = [s for s in selectors if selector_matches(classname, name, s)]
        require(len(matches) == 1, "unexpected or overlapping historical test selector")
        selected[matches[0]] += 1
        adverse = [node.tag for node in row if node.tag in {"failure", "error", "skipped"}]
        require(len(adverse) <= 1, "ambiguous historical JUnit result")
        counts[adverse[0] if adverse else "passed"] += 1
    require(
        dict(selected)
        == (
            expected_counts
            if expected_counts is not None
            else {s: SELECTOR_COUNTS[s] for s in selectors}
        ),
        "historical collection count differs from pinned expected selectors",
    )
    require(int(suite.get("tests", "-1")) == len(seen), "historical JUnit total mismatch")
    for attribute, status in (("failures", "failure"), ("errors", "error"), ("skipped", "skipped")):
        require(
            int(suite.get(attribute, "-1")) == counts[status], "historical JUnit status mismatch"
        )
    return {"tests": len(seen), **{s: counts[s] for s in ("passed", "failure", "error", "skipped")}}


def replay(args: argparse.Namespace, scratch: Path, evidence: dict[str, Any]) -> None:
    lane = None
    if args.reviewed_lane or set(args.test_path).intersection(UBUNTU_REVIEWED_CASES):
        lane = s3e3_test_lanes.load_manifest(ROOT)
        lane.verify_source(ROOT)
        require(
            set(UBUNTU_REVIEWED_CASES) <= set(lane.nodeids),
            "reviewed Ubuntu cases missing from the transfer inventory",
        )
        evidence["lane_manifest_sha256"] = "sha256:" + lane.manifest_sha256
    if args.reviewed_lane and lane is not None:
        selectors = [case for case in lane.nodeids if case not in UBUNTU_REVIEWED_CASES]
        expected_counts = dict.fromkeys(selectors, 1)
    else:
        selectors = validate_selectors(args.test_path)
        expected_counts = {selector: SELECTOR_COUNTS[selector] for selector in selectors}
    evidence["selectors"] = selectors
    evidence["expected_tests"] = sum(expected_counts.values())
    for name in ("home", "temp"):
        (scratch / name).mkdir(mode=0o700)
    env = local_environment(scratch)
    git = shutil.which("git", path=env["PATH"])
    require(git is not None, "Git is required for the exact local archive")
    if git is None:
        raise HistoricalReplayError("Git is unavailable")
    git_command = [str(Path(git).resolve()), "--no-replace-objects", "-C", str(ROOT)]

    def step(
        command: list[str], name: str, *, cwd: Path = scratch, **kwargs: Any
    ) -> tuple[int, Path]:
        return run_step(
            command, name=name, scratch=scratch, cwd=cwd, env=env, evidence=evidence, **kwargs
        )

    _, identity_log = step(
        git_command + ["rev-parse", f"refs/tags/{TAG}", f"refs/tags/{TAG}^{{commit}}"], "tag"
    )
    require(
        identity_log.read_text().splitlines() == [TAG_OBJECT, TAG_COMMIT],
        "historical tag pin mismatch",
    )
    _, type_log = step(git_command + ["cat-file", "-t", TAG_OBJECT], "tag-type")
    require(type_log.read_text().strip() == "tag", "historical tag is not annotated")
    archive = scratch / "source.tar"
    step(
        git_command + ["archive", "--format=tar", "--output=" + str(archive), TAG_OBJECT], "archive"
    )
    source = scratch / "source"
    extract_archive(archive, source)
    if lane is not None:
        lane.verify_source(source, historical=True)
    lock = source / "requirements.lock"
    project = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))
    require(project["project"]["version"] == VERSION, "historical source version mismatch")
    for selector in selectors:
        require((source / selector.partition("::")[0]).is_file(), "historical test missing")
    evidence.update(archive_sha256=digest(archive), requirements_lock_sha256=digest(lock))
    if args.archive_only:
        evidence["status"] = "archive_prepared_not_built_or_tested"
        return

    def build_wheel(python: Path) -> Path:
        _, tools_log = step(
            [str(python), "-I", "-B", "-c", _VERIFY_BUILD_TOOLS, str(lock)], "build-tools"
        )
        evidence["build_tools"] = json.loads(tools_log.read_text(encoding="utf-8"))
        wheel_dir = scratch / "wheel"
        wheel_dir.mkdir(mode=0o700)
        step(
            [
                str(python),
                "-I",
                "-B",
                "-m",
                "build",
                "--wheel",
                "--no-isolation",
                "--outdir",
                str(wheel_dir),
                str(source),
            ],
            "build",
            cwd=source,
        )
        wheels = list(wheel_dir.glob("*.whl"))
        require(len(wheels) == 1, "expected exactly one historical wheel")
        wheel = wheels[0]
        evidence["wheel"] = wheel_identity(wheel)
        return wheel

    if args.prepare_only:
        evidence["dependency_source"] = "invoking_lock_version_checked_build_tools_only_no_install"
        build_wheel(Path(sys.executable))
        evidence["status"] = "historical_wheel_built_not_installed_or_tested"
        return

    venv = scratch / "venv"
    step([sys.executable, "-I", "-B", "-m", "venv", str(venv)], "venv")
    scripts = venv / ("Scripts" if os.name == "nt" else "bin")
    python = scripts / ("python.exe" if os.name == "nt" else "python")
    env = local_environment(scratch, scripts)
    pip = [
        str(python),
        "-I",
        "-B",
        "-m",
        "pip",
        "--isolated",
        "--disable-pip-version-check",
        "--no-input",
    ]
    if args.wheelhouse is not None:
        wheelhouse = args.wheelhouse.resolve(strict=True)
        require(wheelhouse.is_dir(), "dependency wheelhouse must be a directory")
        dependency_source = ["--no-index", "--find-links", str(wheelhouse)]
        evidence["dependency_source"] = "offline_hash_locked_wheelhouse"
    else:
        require(
            args.allow_index, "select offline wheelhouse or explicit dependency download opt-in"
        )
        env.pop("PIP_NO_INDEX", None)
        dependency_source = ["--index-url", "https://pypi.org/simple"]
        evidence["dependency_source"] = "explicit_hash_locked_index_install_only"
    step(
        pip + ["install", "--no-deps", "--require-hashes", *dependency_source, "-r", str(lock)],
        "dependencies",
    )
    env["PIP_NO_INDEX"] = "1"
    wheel = build_wheel(python)
    step(pip + ["install", "--no-index", "--no-deps", str(wheel)], "install")
    step(pip + ["check"], "pip-check")
    identity_args = [str(venv), str(ROOT), str(source)]
    _, verify_log = step(
        [str(python), "-I", "-B", "-c", _VERIFY_IMPORT, *identity_args], "verify-import"
    )
    evidence["installed_identity"] = json.loads(verify_log.read_text(encoding="utf-8"))
    # Exact reviewed functions span several slow historical workflows. Run
    # module groups under separate finite test-process limits and retain every
    # exact JUnit identity. No historical result ever enters dev coverage.
    groups: list[list[str]]
    if args.reviewed_lane:
        by_file: dict[str, list[str]] = {}
        for selector in selectors:
            by_file.setdefault(selector.partition("::")[0], []).append(selector)
        groups = list(by_file.values())
    else:
        groups = [selectors]
    aggregate: Counter[str] = Counter()
    group_evidence: list[dict[str, Any]] = []
    evidence["test_groups"] = group_evidence
    for index, group in enumerate(groups):
        suffix = f"-{index}" if lane is not None else ""
        junit = scratch / f"historical-results{suffix}.xml"
        print(f"Historical group {index + 1}/{len(groups)}: {len(group)} selectors", flush=True)
        code, _ = step(
            [
                str(python),
                "-I",
                "-B",
                "-c",
                _RUN_TESTS,
                *identity_args,
                str(junit),
                str(scratch / f"pytest{suffix}"),
                *group,
            ],
            "tests" + suffix,
            cwd=source,
            timeout=900,
            check=False,
        )
        require(junit.is_file(), "historical test process produced no complete JUnit")
        counts = junit_counts(
            junit,
            group,
            expected_counts={selector: expected_counts[selector] for selector in group},
        )
        aggregate.update(counts)
        print(f"Historical group {index + 1}: exit {code}, outcomes {dict(counts)}", flush=True)
        group_evidence.append(
            {
                "selectors": group,
                "test_exit": code,
                "junit_sha256": digest(junit),
                "outcomes": counts,
            }
        )
        require(
            code == 0 and counts["passed"] == counts["tests"],
            "historical test replay not completely passing",
        )
    evidence.update(test_exit=0, outcomes=dict(aggregate))
    if not args.reviewed_lane:
        evidence["junit_sha256"] = group_evidence[0]["junit_sha256"]
    require(
        aggregate["tests"] == sum(expected_counts.values()),
        "historical replay inventory incomplete",
    )
    require(
        not (scratch / "historical-coverage-not-permitted").exists()
        and not (source / ".coverage").exists(),
        "unexpected historical coverage data",
    )
    evidence["status"] = "historical_contract_replay_passed_not_current_coverage"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scratch", type=Path, required=True, help="new absolute directory outside candidate"
    )
    parser.add_argument("--test-path", action="append", default=[], choices=tuple(SELECTOR_COUNTS))
    parser.add_argument(
        "--reviewed-lane",
        action="store_true",
        help="Replay the exact Windows inventory of cases transferred by the development lane",
    )
    deps = parser.add_mutually_exclusive_group()
    deps.add_argument("--wheelhouse", type=Path, help="offline hash-locked dependency wheelhouse")
    deps.add_argument(
        "--allow-index", action="store_true", help="hosted CI dependency downloads only"
    )
    phases = parser.add_mutually_exclusive_group()
    phases.add_argument(
        "--archive-only", action="store_true", help="prepare exact source archive only"
    )
    phases.add_argument(
        "--prepare-only",
        action="store_true",
        help="build historical wheel with invoking lock-version-checked tools; no install or test",
    )
    args = parser.parse_args()
    if args.reviewed_lane and args.test_path:
        parser.error("--reviewed-lane is an exact manifest and cannot be combined with --test-path")
    if not (
        args.archive_only or args.prepare_only or args.wheelhouse is not None or args.allow_index
    ):
        parser.error("select --wheelhouse or --allow-index (or --archive-only/--prepare-only)")
    if (args.archive_only or args.prepare_only) and (
        args.wheelhouse is not None or args.allow_index
    ):
        parser.error("archive/build-only preparation does not install dependencies")
    try:
        scratch = validate_scratch(args.scratch)
        scratch.mkdir(mode=0o700, exist_ok=False)
    except (OSError, HistoricalReplayError) as exc:
        print(f"historical replay refused: {exc}", file=sys.stderr)
        return 1
    evidence: dict[str, Any] = {
        "format": "agent-assure-s3e3-historical-replay/1",
        "tag": TAG,
        "tag_object": TAG_OBJECT,
        "commit": TAG_COMMIT,
        "status": "incomplete",
        "steps": [],
        "candidate_coverage_eligible": False,
        "release_authority": False,
    }
    try:
        replay(args, scratch, evidence)
        code = 0
    except (
        OSError,
        ValueError,
        RuntimeError,
        tarfile.TarError,
        zipfile.BadZipFile,
        ET.ParseError,
    ) as exc:
        evidence.update(status="historical_replay_failed", error=str(exc))
        code = 1
    with (scratch / "result.json").open("x", encoding="utf-8") as output:
        json.dump(evidence, output, indent=2, sort_keys=True)
        output.write("\n")
    print(f"{evidence['status']}: {scratch / 'result.json'}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
