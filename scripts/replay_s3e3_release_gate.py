"""Route the original v0.7.0 release-check to an isolated historical checkout.

This is historical engineering evidence, never a development coverage result,
publication, release authority or replacement of an original release check.
The only gate commands are the two exact commands from the tagged CI matrix.
Dependency downloads require explicit hosted-CI opt-in; gate execution is
configured to use the owned, hash-locked wheelhouse offline.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import replay_s3e3_historical_contracts as historical  # noqa: E402

TAG = "v0.7.0"
TAG_OBJECT = "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
TAG_COMMIT = "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"
VERSION = "0.7.0"
PYTHON_VERSIONS = ("3.11", "3.12", "3.13", "3.14")
LOCAL_SECONDS = 1800
HOSTED_SECONDS = 10620  # Original 180-minute matrix, with 3 minutes for CI readback.
LOCAL_BYTES = 512 * 1024 * 1024
HOSTED_BYTES = 8 * 1024 * 1024 * 1024
MAX_GIT_BYTES = 128 * 1024 * 1024
MAX_TREE_BYTES = 64 * 1024 * 1024
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_TREE_MEMBERS = 10_000
MAX_LOG_BYTES = 32 * 1024 * 1024
MAX_OWNED_ENTRIES = 300_000
MAX_FROZEN_BYTES = 256 * 1024 * 1024
MAX_FROZEN_ENTRIES = 20_000
FROZEN_ROOTS = ("schemas", "tests/golden", "evidence/synthetic", "docs/governance/v1/sprint2")

# Earlier final-release refs are required because the unchanged tagged-schema
# check would otherwise accept a partial tag history. These are exact existing
# objects, not new tags or claims of qualification.
RELEASE_REFS = {
    "v0.1.0": "0e9439f41c94d03bfb3dfc6b5d1ae971492044ca",
    "v0.2.0": "d9a5309f5661718951d19966aaa6b8083ac9a818",
    "v0.3.0": "282208d83c66fed204031072fad48015067e3362",
    "v0.3.1": "5577bfea104933873888e18eb766a54fcb085295",
    "v0.4.2": "52f0654e330361e8a43cbc4425c95c77dedffd0f",
    "v0.4.4": "3a28452f676b37f1caa03ff7328830747f8ca692",
    "v0.5.0": "87390c29ab88787c125815a1122b4ba2d68f8265",
    "v0.6.0": "2c83bafc0e53f25ee27f72179797331d0d7fc5d4",
    "v0.6.1": "aee5a1f440f6240b8f32a5bcde0ec032f4fcfdd2",
    "v0.6.2": "41f89c1c13e4b6a5c3fef061cc27c34f3fda2322",
    "v0.6.3": "60d13b216e7cc93f4fccfd70970a6beeaa43aca6",
    "v0.6.4": "c022dff5dc00753a648173cccdd8b514e0fe60f2",
    "v0.6.5": "51a7968ea5e22313d8834fe62b47796571cd1655",
    TAG: TAG_OBJECT,
}
FINAL_TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+\Z")
OID = re.compile(r"[a-f0-9]{40}\Z")


class ReleaseGateError(RuntimeError):
    """The pinned isolated historical release gate did not establish its result."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ReleaseGateError(message)


def canonical_digest(value: Any) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        ).hexdigest()
    )


def is_link(path: Path) -> bool:
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def owned_bytes(root: Path) -> int:
    """Count owned files without traversing virtualenv links or reparse points."""
    total = entries = 0
    for current, directories, files in os.walk(root, followlinks=False):
        folder = Path(current)
        entries += len(directories) + len(files)
        require(entries <= MAX_OWNED_ENTRIES, "owned scratch entry limit exceeded")
        # A file can disappear between the enumeration and sampling.
        for name in files:
            try:
                total += (folder / name).lstat().st_size
            except FileNotFoundError:
                continue
        kept = []
        for name in directories:
            try:
                if not is_link(folder / name):
                    kept.append(name)
            except FileNotFoundError:
                continue
        directories[:] = kept
    return total


def frozen_snapshot(root: Path) -> dict[str, Any]:
    """Exact candidate frozen-file identities, not a test or coverage claim."""
    records: list[dict[str, Any]] = []
    total = 0
    for relative in FROZEN_ROOTS:
        folder = root / relative
        if not folder.exists():
            # The historical CI checkout predates some of these paths.
            continue
        historical.reject_link_chain(folder)
        require(folder.is_dir(), "candidate frozen root is not a directory")
        for current, directories, files in os.walk(folder, followlinks=False):
            parent = Path(current)
            require(all(not is_link(parent / name) for name in directories), "linked frozen root")
            for name in sorted(files):
                file = parent / name
                info = file.lstat()
                require(not is_link(file) and stat.S_ISREG(info.st_mode), "linked frozen file")
                total += info.st_size
                require(
                    total <= MAX_FROZEN_BYTES and len(records) < MAX_FROZEN_ENTRIES,
                    "candidate frozen snapshot bound exceeded",
                )
                records.append(
                    {
                        "path": file.relative_to(root).as_posix(),
                        "bytes": info.st_size,
                        "sha256": historical.digest(file),
                    }
                )
    records.sort(key=lambda row: row["path"])
    return {"members": len(records), "bytes": total, "sha256": canonical_digest(records)}


@dataclass(frozen=True)
class TreeMember:
    path: str
    object_id: str
    bytes: int
    mode: str


def parse_tree(data: bytes) -> tuple[TreeMember, ...]:
    require(len(data) <= MAX_LOG_BYTES and data.endswith(b"\0"), "invalid Git tree listing")
    members: list[TreeMember] = []
    names: set[str] = set()
    total = 0
    for row in data[:-1].split(b"\0"):
        metadata, name = row.split(b"\t", 1)
        mode, kind, object_id, size = metadata.decode("ascii").split()
        require(mode in {"100644", "100755"} and kind == "blob", "nonregular Git tree member")
        require(OID.fullmatch(object_id) is not None and size.isdecimal(), "invalid Git blob")
        member = historical.archive_member_path(name.decode("utf-8"), directory=False).as_posix()
        identity = member.casefold()
        require(identity not in names, "duplicate or case-variant Git member")
        names.add(identity)
        count = int(size)
        total += count
        require(
            count <= MAX_FILE_BYTES and total <= MAX_TREE_BYTES and len(names) <= MAX_TREE_MEMBERS,
            "Git source tree bound exceeded",
        )
        members.append(TreeMember(member, object_id, count, mode))
    require(bool(members), "empty Git source tree")
    return tuple(members)


def verify_tree(source: Path, members: tuple[TreeMember, ...]) -> dict[str, Any]:
    records = []
    for member in members:
        path = source / member.path
        historical.reject_link_chain(path)
        info = path.lstat()
        require(
            stat.S_ISREG(info.st_mode) and info.st_size == member.bytes, "Git blob size differs"
        )
        raw = path.read_bytes()
        require(len(raw) == member.bytes, "Git blob changed while being read")
        blob = hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()
        require(blob == member.object_id, f"Git checkout bytes differ: {member.path}")
        if os.name != "nt":
            require(bool(info.st_mode & stat.S_IXUSR) == (member.mode == "100755"), "mode differs")
        records.append(
            {"path": member.path, "mode": member.mode, "sha256": hashlib.sha256(raw).hexdigest()}
        )
    return {
        "members": len(members),
        "bytes": sum(member.bytes for member in members),
        "sha256": canonical_digest(records),
    }


def validate_release_refs(data: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for row in data.splitlines():
        object_id, ref = row.split(" ", 1)
        require(
            OID.fullmatch(object_id) is not None and ref.startswith("refs/tags/"), "invalid tag"
        )
        name = ref.removeprefix("refs/tags/")
        if FINAL_TAG.fullmatch(name):
            require(name not in found, "duplicate release tag")
            found[name] = object_id
    require(found == RELEASE_REFS, "historical final-release tag roster differs")
    return found


def selected_python() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}"


def validate_options(args: argparse.Namespace) -> None:
    require(args.python_version == selected_python(), "selected Python matrix identity differs")
    require(args.python_version in PYTHON_VERSIONS, "unexpected Python matrix version")
    if args.source_only:
        require(
            not args.hosted_ci and not args.allow_index and args.wheelhouse is None,
            "source-only action cannot install dependencies or execute gates",
        )
    else:
        require(args.hosted_ci, "historical full release gate is reserved for the hosted CI matrix")
        require(
            args.allow_index != (args.wheelhouse is not None),
            "select exactly one dependency source",
        )
    if args.hosted_ci:
        require(
            os.name == "posix" and os.environ.get("GITHUB_ACTIONS") == "true", "hosted CI required"
        )
        runner = os.environ.get("RUNNER_TEMP", "")
        require(
            bool(runner) and Path(runner).is_absolute(), "hosted runner scratch root unavailable"
        )
        require(
            args.scratch.parent.resolve(strict=True).is_relative_to(
                Path(runner).resolve(strict=True)
            ),
            "hosted scratch must be inside RUNNER_TEMP",
        )


def stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if sys.platform != "win32":
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    else:
        process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        if sys.platform != "win32":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        else:
            process.kill()
        process.wait(timeout=5)


class Steps:
    """Fixed-argument subprocess evidence and sampled resource ceilings."""

    def __init__(self, scratch: Path, evidence: dict[str, Any], *, hosted: bool) -> None:
        self.scratch = scratch
        self.steps: list[dict[str, Any]] = evidence["steps"]
        self.limit = HOSTED_BYTES if hosted else LOCAL_BYTES
        self.deadline = time.monotonic() + (HOSTED_SECONDS if hosted else LOCAL_SECONDS)

    def run(
        self,
        name: str,
        command: list[str],
        *,
        cwd: Path,
        env: dict[str, str],
        timeout: int = 600,
        expected: int = 0,
    ) -> Path:
        require(cwd.resolve().is_relative_to(self.scratch), "subprocess cwd outside owned scratch")
        deadline = min(self.deadline, time.monotonic() + timeout)
        require(deadline > time.monotonic(), "historical release wall allowance exhausted")
        log = self.scratch / (name + ".log")
        observation: dict[str, Any] = {"name": name, "command": command, "expected_exit": expected}
        self.steps.append(observation)
        process: subprocess.Popen[bytes] | None = None
        started = time.monotonic()
        try:
            with log.open("xb") as stream:
                process = subprocess.Popen(
                    command,
                    cwd=cwd,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    start_new_session=os.name == "posix",
                )
                sample_at = started
                while process.poll() is None:
                    now = time.monotonic()
                    require(now < deadline, f"{name} exceeded wall allowance")
                    require(log.stat().st_size <= MAX_LOG_BYTES, f"{name} log bound exceeded")
                    if now >= sample_at:
                        require(
                            owned_bytes(self.scratch) <= self.limit, "owned scratch bound exceeded"
                        )
                        sample_at = now + 2
                    time.sleep(0.1)
                observation["exit"] = process.returncode
            require(process.returncode == expected, f"{name} failed with exit {process.returncode}")
            require(log.stat().st_size <= MAX_LOG_BYTES, f"{name} log bound exceeded")
            require(owned_bytes(self.scratch) <= self.limit, "owned scratch bound exceeded")
            return log
        finally:
            if process is not None:
                stop_process(process)
                observation["exit"] = process.returncode
            observation["elapsed_seconds"] = round(time.monotonic() - started, 6)
            if log.is_file():
                observation["log_bytes"] = log.stat().st_size
                if log.stat().st_size <= MAX_LOG_BYTES:
                    observation["log_sha256"] = historical.digest(log)


def git_prefix(git: str, directory: Path, hooks: Path) -> list[str]:
    return [
        git,
        "--no-replace-objects",
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.longpaths=true",
        "-c",
        "core.hooksPath=" + str(hooks),
        "-C",
        str(directory),
    ]


def verify_repository(
    steps: Steps, git: str, root: Path, env: dict[str, str], hooks: Path, *, label: str
) -> None:
    command = git_prefix(git, root, hooks)

    def read(name: str, args: list[str]) -> str:
        return steps.run(label + "-" + name, command + args, cwd=steps.scratch, env=env).read_text()

    require(
        read("shallow", ["rev-parse", "--is-shallow-repository"]).strip() == "false",
        "historical release requires complete Git history",
    )
    require(
        read(
            "tag", ["rev-parse", "refs/tags/" + TAG, "refs/tags/" + TAG + "^{commit}"]
        ).splitlines()
        == [TAG_OBJECT, TAG_COMMIT],
        "historical tag pin mismatch",
    )
    require(
        read("tag-type", ["cat-file", "-t", TAG_OBJECT]).strip() == "tag",
        "historical tag is not annotated",
    )
    validate_release_refs(read("release-refs", ["show-ref", "--tags"]))


def verify_git_size(data: str) -> None:
    values = dict(line.split(": ", 1) for line in data.splitlines() if ": " in line)
    for key in ("size", "size-pack"):
        require(key in values and values[key].isdecimal(), "Git object inventory differs")
    require(
        1024 * (int(values["size"]) + int(values["size-pack"])) <= MAX_GIT_BYTES,
        "Git object inventory exceeds clone bound",
    )


def assert_historical_head(
    steps: Steps,
    command: list[str],
    source: Path,
    env: dict[str, str],
    *,
    label: str,
    initial: bool,
) -> None:
    head = steps.run(label + "-head", command + ["rev-parse", "HEAD"], cwd=source, env=env)
    require(head.read_text().strip() == TAG_COMMIT, "historical HEAD differs")
    steps.run(
        label + "-detached",
        command + ["symbolic-ref", "-q", "HEAD"],
        cwd=source,
        env=env,
        expected=1,
    )
    tracked = steps.run(
        label + "-status",
        command + ["status", "--porcelain=v1", "--untracked-files=" + ("all" if initial else "no")],
        cwd=source,
        env=env,
    )
    require(not tracked.read_bytes(), "historical checkout has changed tracked source bytes")


VERIFY_EDITABLE_IDENTITY = r"""
from importlib.metadata import distribution
from pathlib import Path
from urllib.parse import unquote, urlsplit
from urllib.request import url2pathname
import json, sys
import agent_assure
source, venv, candidate = (Path(x).resolve(strict=True) for x in sys.argv[1:4])
dist = distribution('agent-assure')
package = Path(agent_assure.__file__).resolve(strict=True)
metadata = Path(dist.locate_file('')).resolve(strict=True)
direct_url = json.loads(dist.read_text('direct_url.json') or '{}')
url = urlsplit(direct_url.get('url', ''))
origin = (Path(url2pathname(unquote(url.path))).resolve(strict=True)
          if url.scheme == 'file' else None)
if (dist.version != '0.7.0' or agent_assure.__version__ != '0.7.0' or
        agent_assure.SCHEMA_VERSION != '0.6.6' or Path(sys.prefix).resolve() != venv or
        package != (source / 'src/agent_assure/__init__.py').resolve(strict=True) or
        not metadata.is_relative_to(venv) or package.is_relative_to(candidate) or
        origin != source or direct_url.get('dir_info') != {'editable': True} or url.netloc):
    raise RuntimeError('genuine historical editable installed identity differs')
print(json.dumps({'version': dist.version, 'import_version': agent_assure.__version__,
                  'schema_version': agent_assure.SCHEMA_VERSION, 'editable_source': str(source),
                  'package': str(package), 'venv': str(venv), 'python': sys.version},
                 sort_keys=True))
"""


def gate_commands(make: str, python: Path) -> tuple[list[str], list[str]]:
    """No caller-selected targets, flags, executable strings or golden updates."""
    return [make, "release-check"], [str(python), "scripts/update_golden.py"]


def release_environment(scratch: Path, scripts: Path | None = None) -> dict[str, str]:
    env = historical.local_environment(scratch, scripts)
    # A local clone opens the source gitdir directly. Authorize only the two
    # exact existing repository paths for that per-process Git configuration,
    # not a wildcard or change to the user's global configuration.
    env.update(
        GIT_CONFIG_COUNT="2",
        GIT_CONFIG_KEY_1="safe.directory",
        GIT_CONFIG_VALUE_1=(ROOT / ".git").as_posix(),
        GIT_ALLOW_PROTOCOL="file",
        PIP_NO_CACHE_DIR="1",
    )
    return env


def run_release(args: argparse.Namespace, scratch: Path, evidence: dict[str, Any]) -> None:
    for name in ("home", "temp", "no-hooks", "wheelhouse"):
        (scratch / name).mkdir(mode=0o700)
    env = release_environment(scratch)
    hooks = scratch / "no-hooks"
    git_path = shutil.which("git", path=env["PATH"])
    require(git_path is not None, "Git is unavailable")
    if git_path is None:
        raise ReleaseGateError("Git is unavailable")
    git = str(Path(git_path).resolve(strict=True))
    steps = Steps(scratch, evidence, hosted=args.hosted_ci)
    before = frozen_snapshot(ROOT)
    evidence["candidate_frozen_before"] = before
    try:
        verify_repository(steps, git, ROOT, env, hooks, label="candidate")
        original = git_prefix(git, ROOT, hooks)
        git_size = steps.run(
            "git-object-inventory", original + ["count-objects", "-v"], cwd=scratch, env=env
        )
        verify_git_size(git_size.read_text())
        listing = steps.run(
            "tag-tree", original + ["ls-tree", "-r", "-l", "-z", TAG_COMMIT], cwd=scratch, env=env
        )
        members = parse_tree(listing.read_bytes())
        source = scratch / "source"
        steps.run(
            "clone",
            original
            + ["clone", "--no-hardlinks", "--no-checkout", "--local", "--", str(ROOT), str(source)],
            cwd=scratch,
            env=env,
        )
        command = git_prefix(git, source, hooks)
        require(not (source / ".git/objects/info/alternates").exists(), "shared Git object store")
        steps.run("checkout", command + ["checkout", "--detach", TAG_COMMIT], cwd=scratch, env=env)
        steps.run("remove-origin", command + ["remote", "remove", "origin"], cwd=source, env=env)
        require(
            not steps.run("no-remotes", command + ["remote"], cwd=source, env=env).read_bytes(),
            "historical checkout must not have remotes",
        )
        verify_repository(steps, git, source, env, hooks, label="historical")
        assert_historical_head(steps, command, source, env, label="initial", initial=True)
        evidence["historical_source_tree"] = verify_tree(source, members)
        evidence["release_refs"] = RELEASE_REFS
        project = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))
        require(project["project"]["version"] == VERSION, "historical project version differs")
        lock = source / "requirements.lock"
        evidence["requirements_lock_sha256"] = historical.digest(lock)
        if args.source_only:
            evidence["status"] = "historical_release_source_verified_not_tested"
            return

        venv = scratch / "venv"
        steps.run(
            "venv", [sys.executable, "-I", "-B", "-m", "venv", str(venv)], cwd=scratch, env=env
        )
        scripts = venv / "bin"
        python = scripts / "python"
        env = release_environment(scratch, scripts)
        pip = [
            str(python),
            "-I",
            "-B",
            "-m",
            "pip",
            "--isolated",
            "--no-input",
            "--disable-pip-version-check",
            "--no-cache-dir",
        ]
        wheelhouse = scratch / "wheelhouse"
        download_env = dict(env)
        if args.allow_index:
            download_env.pop("PIP_NO_INDEX", None)
            dependency_source = ["--index-url", "https://pypi.org/simple"]
            evidence["dependency_source"] = "explicit_hosted_hash_locked_index_download"
        else:
            external = args.wheelhouse.resolve(strict=True)
            historical.reject_link_chain(external)
            require(external.is_dir(), "offline dependency wheelhouse unavailable")
            dependency_source = ["--no-index", "--find-links", str(external)]
            evidence["dependency_source"] = "offline_hash_locked_wheelhouse"
        steps.run(
            "locked-download",
            pip
            + [
                "download",
                "--require-hashes",
                "--no-deps",
                "--only-binary",
                ":all:",
                *dependency_source,
                "--dest",
                str(wheelhouse),
                "-r",
                str(lock),
            ],
            cwd=source,
            env=download_env,
            timeout=1800,
        )
        wheel_records = []
        for wheel in sorted(wheelhouse.iterdir()):
            require(
                wheel.suffix == ".whl" and not is_link(wheel) and wheel.is_file(),
                "unexpected material in owned dependency wheelhouse",
            )
            wheel_records.append({"name": wheel.name, "sha256": historical.digest(wheel)})
        require(bool(wheel_records), "no hash-locked dependency wheels")
        evidence["dependency_wheels"] = wheel_records
        env.update(PIP_NO_INDEX="1", PIP_FIND_LINKS=wheelhouse.as_uri())
        steps.run(
            "locked-install",
            pip
            + [
                "install",
                "--no-index",
                "--find-links",
                str(wheelhouse),
                "--no-deps",
                "--require-hashes",
                "-r",
                str(lock),
            ],
            cwd=source,
            env=env,
            timeout=1800,
        )
        steps.run(
            "editable-install",
            pip + ["install", "--no-index", "--no-deps", "--no-build-isolation", "-e", str(source)],
            cwd=source,
            env=env,
        )
        steps.run("pip-check", pip + ["check"], cwd=source, env=env)
        identity = [
            str(python),
            "-I",
            "-B",
            "-c",
            VERIFY_EDITABLE_IDENTITY,
            str(source),
            str(venv),
            str(ROOT),
        ]
        evidence["installed_identity"] = json.loads(
            steps.run("identity-before", identity, cwd=scratch, env=env).read_text()
        )
        make_path = shutil.which("make", path=env["PATH"])
        require(make_path is not None, "original make command is unavailable")
        if make_path is None:
            raise ReleaseGateError("make is unavailable")
        make, goldens = gate_commands(str(Path(make_path).resolve(strict=True)), python)
        # Original release-check itself includes the unchanged tagged smoke
        # wheel checks. Its nested pip downloads see the owned wheelhouse and
        # PIP_NO_INDEX; there is no release-publish-check or publication route.
        steps.run("release-check", make, cwd=source, env=env, timeout=HOSTED_SECONDS)
        steps.run("golden-check", goldens, cwd=source, env=env, timeout=HOSTED_SECONDS)
        evidence["installed_identity_after"] = json.loads(
            steps.run("identity-after", identity, cwd=scratch, env=env).read_text()
        )
        require(
            evidence["installed_identity"] == evidence["installed_identity_after"],
            "historical installed identity changed",
        )
        assert_historical_head(steps, command, source, env, label="final", initial=False)
        require(
            evidence["historical_source_tree"] == verify_tree(source, members),
            "historical tracked bytes changed",
        )
        verify_repository(steps, git, source, env, hooks, label="historical-final")
        evidence["status"] = "historical_release_gate_passed_not_current_coverage"
    finally:
        after = frozen_snapshot(ROOT)
        evidence["candidate_frozen_after"] = after
        evidence["candidate_frozen_unchanged"] = before == after
        require(before == after, "current frozen artifacts changed during historical route")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, required=True, help="new absolute owned scratch")
    parser.add_argument("--python-version", required=True, choices=PYTHON_VERSIONS)
    parser.add_argument("--hosted-ci", action="store_true", help="original hosted release matrix")
    parser.add_argument(
        "--source-only", action="store_true", help="local exact source verification only"
    )
    dependencies = parser.add_mutually_exclusive_group()
    dependencies.add_argument(
        "--allow-index", action="store_true", help="hosted hash-locked download only"
    )
    dependencies.add_argument(
        "--wheelhouse", type=Path, help="offline hash-locked dependency wheelhouse"
    )
    args = parser.parse_args()
    try:
        validate_options(args)
        scratch = historical.validate_scratch(args.scratch)
        scratch.mkdir(mode=0o700, exist_ok=False)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"historical release route refused: {exc}", file=sys.stderr)
        return 1
    evidence: dict[str, Any] = {
        "format": "agent-assure-s3e3-historical-release-gate/1",
        "tag": TAG,
        "tag_object": TAG_OBJECT,
        "commit": TAG_COMMIT,
        "python_matrix_version": args.python_version,
        "status": "incomplete",
        "authorization_effect": "none",
        "candidate_coverage_eligible": False,
        "release_authority": False,
        "publication": False,
        "steps": [],
    }
    try:
        run_release(args, scratch, evidence)
        code = 0
    except (OSError, ValueError, RuntimeError) as exc:
        evidence.update(status="historical_release_gate_failed", error=str(exc))
        code = 1
    with (scratch / "result.json").open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(evidence, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    print(f"{evidence['status']}: {scratch / 'result.json'}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
