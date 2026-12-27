"""Stage the Sprint 4 installed-wheel suites from an exact committed Git tree."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from typing import IO

TEST_FILES = (
    "tests/unit/canonical/test_v1_decision_serialization.py",
    "tests/unit/policies/test_v1_trust_eligibility.py",
    "tests/unit/release/test_v1_trust_serialization.py",
    "tests/unit/streaming/test_v1_evidence_completeness.py",
    "tests/unit/streaming/test_v1_artifact_io.py",
    "tests/unit/statistics/test_v1_fixture_replay.py",
)
_SUPPORT_FILES = ("pytest.ini", "tests/conftest.py", "schemas/v1.0.0rc1/compatibility-matrix.json")
_SUPPORT_TREES = ("tests/fixtures", "schemas")
_REQUIRED_FILES = (*_SUPPORT_FILES, *TEST_FILES)
_OID = re.compile(r"[0-9a-f]+\Z")
_OID_WIDTHS = {"sha1": 40, "sha256": 64}
_UNSAFE_COMPONENT = re.compile(r'[<>:"\\|?*\x00-\x1f\x7f]')
_RESERVED_COMPONENT = re.compile(r"(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[1-9¹²³])")
_MANIFEST = "snapshot-manifest.json"
_COPY_SIZE = 1024 * 1024


@dataclass(frozen=True)
class _Entry:
    path: str
    oid: str


def _git(repo: Path) -> list[str]:
    return ["git", "--no-replace-objects", "-C", str(repo)]


def _git_environment() -> dict[str, str]:
    return dict(os.environ, GIT_NO_LAZY_FETCH="1")


@dataclass(frozen=True)
class _GitObjects:
    requests: IO[bytes]
    responses: IO[bytes]
    algorithm: str

    def copy(self, oid: str, kind: str, output: IO[bytes]) -> str:
        oid_bytes = oid.encode("ascii")
        self.requests.write(oid_bytes + b"\n")
        self.requests.flush()
        header = self.responses.readline(128)
        fields = header.removesuffix(b"\n").split(b" ")
        if (
            len(fields) != 3
            or fields[:2] != [oid_bytes, kind.encode("ascii")]
            or not fields[2].isdigit()
            or not header.endswith(b"\n")
        ):
            raise ValueError(f"invalid Git {kind} header for {oid}")
        remaining = int(fields[2])
        # Git object identity includes the canonical type and length header.
        object_hash = hashlib.new(self.algorithm, f"{kind} {remaining}\0".encode("ascii"))
        content_hash = hashlib.sha256()
        while remaining:
            block = self.responses.read(min(remaining, _COPY_SIZE))
            if not block:
                raise ValueError(f"truncated Git {kind} {oid}")
            output.write(block)
            object_hash.update(block)
            content_hash.update(block)
            remaining -= len(block)
        if self.responses.read(1) != b"\n":
            raise ValueError(f"missing Git {kind} delimiter for {oid}")
        if object_hash.hexdigest() != oid:
            raise ValueError(f"Git {kind} object digest mismatch for {oid}")
        return "sha256:" + content_hash.hexdigest()

    def read(self, oid: str, kind: str) -> bytes:
        output = BytesIO()
        self.copy(oid, kind, output)
        return output.getvalue()


def _tree_entries(raw: bytes, oid_width: int) -> dict[bytes, tuple[bytes, str]]:
    entries: dict[bytes, tuple[bytes, str]] = {}
    cursor = 0
    while cursor < len(raw):
        mode_end = raw.find(b" ", cursor)
        name_end = raw.find(b"\0", mode_end + 1)
        oid_end = name_end + 1 + oid_width // 2
        if mode_end < 0 or name_end < 0 or oid_end > len(raw):
            raise ValueError("invalid Git tree entry")
        mode = raw[cursor:mode_end]
        name = raw[mode_end + 1 : name_end]
        if not name or b"/" in name or name in entries:
            raise ValueError("invalid or duplicate Git tree entry name")
        entries[name] = (mode, raw[name_end + 1 : oid_end].hex())
        cursor = oid_end
    return entries


def _select_entries(objects: _GitObjects, tree: str) -> list[_Entry]:
    required_paths = {path.encode("utf-8") for path in _REQUIRED_FILES}
    support_roots = {path.encode("utf-8") for path in _SUPPORT_TREES}
    directories = support_roots | {
        path[:index]
        for path in required_paths | support_roots
        for index, char in enumerate(path)
        if char == ord("/")
    }

    entries: dict[str, _Entry] = {}
    folded: dict[str, str] = {}
    # Read only trees needed for the installed selection. Each read verifies
    # the object before its entries can be used to resolve the next path.
    pending = [(b"", tree, False)]
    while pending:
        parent, oid, include_all = pending.pop()
        for name, (mode, entry_oid) in _tree_entries(objects.read(oid, "tree"), len(tree)).items():
            relative = parent + b"/" + name if parent else name
            include_subtree = include_all or relative in support_roots
            if not (include_subtree or relative in directories or relative in required_paths):
                continue
            path = relative.decode("utf-8")
            part = path.rsplit("/", 1)[-1]
            if (
                part[-1] in {".", " "}
                or _UNSAFE_COMPONENT.search(part)
                or part.casefold() == ".git"
                or _RESERVED_COMPONENT.fullmatch(part.split(".")[0].strip().casefold())
            ):
                raise ValueError(f"unsafe snapshot input path: {path!r}")
            previous = folded.setdefault(path.casefold(), path)
            if previous != path:
                raise ValueError(
                    f"case-insensitive snapshot name collision: {previous!r}, {path!r}"
                )
            if mode == b"40000" and relative not in required_paths:
                pending.append((relative, entry_oid, include_subtree))
                continue
            if mode not in {b"100644", b"100755"} or relative in directories:
                raise ValueError(f"snapshot input is not a regular Git file: {path!r}")
            entries[path] = _Entry(path, entry_oid)

    missing = set(_REQUIRED_FILES) - entries.keys()
    missing.update(
        tree for tree in _SUPPORT_TREES if not any(path.startswith(f"{tree}/") for path in entries)
    )
    if missing:
        raise ValueError(f"missing committed snapshot inputs: {', '.join(sorted(missing))}")
    return sorted(entries.values(), key=lambda entry: entry.path)


def _stage_inputs(
    repo: Path, commit: str, algorithm: str, output: Path
) -> tuple[str, dict[str, str]]:
    with subprocess.Popen(
        [*_git(repo), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env=_git_environment(),
    ) as process:
        assert process.stdin is not None and process.stdout is not None
        objects = _GitObjects(process.stdin, process.stdout, algorithm)
        try:
            tree_header = objects.read(commit, "commit").split(b"\n", 1)[0]
            prefix, _, tree_bytes = tree_header.partition(b" ")
            tree = tree_bytes.decode("ascii")
            if prefix != b"tree" or len(tree) != len(commit) or not _OID.fullmatch(tree):
                raise ValueError("Git commit does not identify a root tree")
            entries = _select_entries(objects, tree)
            output.mkdir(mode=0o700)
            digests = {}
            for entry in entries:
                target = output / entry.path
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as handle:
                    digests[entry.path] = objects.copy(entry.oid, "blob", handle)
        except BaseException:
            process.kill()
            raise
        finally:
            process.stdin.close()
        if process.wait():
            raise ValueError("Git failed while reading snapshot inputs")
    return tree, digests


def stage(repo: Path, commit: str, output: Path) -> Path:
    """Stage into a new scratch directory and publish the manifest only on success.

    The output parent must already exist. If materialization fails, the target
    directory is incomplete until it is discarded. Retry with a fresh target.
    """
    repo = repo.resolve(strict=True)
    algorithm = (
        subprocess.check_output(
            [*_git(repo), "rev-parse", "--show-object-format=storage"], env=_git_environment()
        )
        .decode("ascii")
        .strip()
    )
    oid_width = _OID_WIDTHS.get(algorithm)
    if oid_width is None:
        raise ValueError(f"unsupported Git object format: {algorithm}")
    if len(commit) != oid_width or _OID.fullmatch(commit) is None:
        raise ValueError("select an exact full Git commit object ID")
    bare = subprocess.check_output(
        [*_git(repo), "rev-parse", "--is-bare-repository"], env=_git_environment()
    )
    if bare.strip() == b"false":
        top_level = subprocess.check_output(
            [*_git(repo), "rev-parse", "--show-toplevel"], env=_git_environment()
        )
        repo = Path(os.fsdecode(top_level).rstrip("\r\n")).resolve(strict=True)
    output = output.absolute()
    output = output.parent.resolve(strict=True) / output.name
    if output.is_relative_to(repo):
        raise ValueError("snapshot output must be outside the source checkout")
    resolved = (
        subprocess.check_output(
            [*_git(repo), "rev-parse", "--verify", "--end-of-options", f"{commit}^{{commit}}"],
            env=_git_environment(),
        )
        .decode("ascii")
        .strip()
    )
    if commit != resolved:
        raise ValueError("snapshot source must be the exact commit object")
    tree, digests = _stage_inputs(repo, commit, algorithm, output)
    manifest = output / _MANIFEST
    pending = output / (_MANIFEST + ".pending")
    with pending.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(
            {
                "format": "agent-assure-s4-installed-test-snapshot/1",
                "commit": commit,
                "tree": tree,
                "test_files": TEST_FILES,
                "files_sha256": digests,
            },
            handle,
            indent=2,
        )
        handle.write("\n")
    pending.rename(manifest)
    return manifest


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd(), help="checkout holding the commit")
    parser.add_argument("--commit", required=True, help="full Git commit object ID")
    parser.add_argument("--out", type=Path, required=True, help="new scratch directory")
    args = parser.parse_args(argv)
    try:
        manifest = stage(args.repo, args.commit, args.out)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Sprint 4 installed test snapshot: {error}", file=sys.stderr)
        return 1
    print(manifest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
