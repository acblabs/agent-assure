"""Measure the Sprint 4 alpha writers through the installed synthetic consumer."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from importlib import import_module, metadata
from pathlib import Path

from jsonschema import Draft202012Validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.v1 import inspect_v1_original_content
from agent_assure.schema.v1_base import MAX_V1_WIRE_TEXT_BYTES
from agent_assure.schema.v1_compatibility import CompatibilityKey, load_compatibility_matrix
from agent_assure.schema.v1_digest_graph import V1DigestGraph
from agent_assure.schema.validation import inspect_installed_reader_compatibility

_VERSION = "1.0.0a4"
_SCHEMA_VERSION = "1.0.0rc1"
_TICKET = "V1-DIST-01"
_MATRIX_RESOURCE = f"schema_resources/package/{_VERSION}/compatibility-matrix.json"
_MATRIX_DIGEST = "sha256:2673b913483129a26325cd6e7120a8ebd598b4b507dde510fdfb4ee79fe7b4d3"
_COMPONENTS = ("authority", "prepare", "verify", "runtime")
_TESTS = tuple(f"tests/unit/release/test_s4_alpha_publication_{name}.py" for name in _COMPONENTS)
_FIXTURES = (
    "pytest.ini",
    "tests/conftest.py",
    "tests/unit/schema/test_v1_wire_contracts.py",
    "tests/unit/schema/test_v1_digest_projections.py",
)
_RUNTIME_FIXTURE = "tests.unit.release.test_s4_alpha_publication_runtime"
_BOTH_CHANNELS = ("github", "pypi")


@dataclass(frozen=True)
class _Writer:
    kind: str
    scope: str
    function: str
    samples: tuple[str, ...]
    cell_sha256: str

    @property
    def contract(self) -> str:
        return f"{self.kind}/v1"

    @property
    def entry_point(self) -> str:
        module = "prepare" if self.scope == "prepare" else "verify"
        return f"agent_assure.alpha_publication_{module}:{self.function}"


_WRITERS = (
    _Writer(
        "release-candidate-manifest",
        "prepare",
        "write_candidate_manifest",
        ("candidate",),
        "09c985dab55e4f961b2873086b9411f2f5454b4584667d704500881058a458f8",
    ),
    _Writer(
        "channel-artifact-manifest",
        "prepare",
        "write_channel_manifest",
        _BOTH_CHANNELS,
        "26107c0b5cb19c3e6be6a08de3f57c81892d8478af1ec38916cbe9b777acc94b",
    ),
    _Writer(
        "candidate-install-verification",
        "read-back",
        "write_install_proof",
        ("install",),
        "f26af107bb226a6bf6b867a32fda4558237b7e38f46dbc65c174424505a1fba1",
    ),
    _Writer(
        "channel-publication-receipt",
        "read-back",
        "write_channel_receipt",
        _BOTH_CHANNELS,
        "92e52b8432cd82d6360c407a002592ea659220921a873486d7fc6d53d19138a0",
    ),
    _Writer(
        "preview-publication",
        "read-back",
        "write_preview_completion",
        ("preview",),
        "b4fd1e06d3926e4e6acf30eb5ccdac87805b5c9f33e4ee2d1cf4cc1c51df947f",
    ),
)


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _git(repo: Path, *args: str) -> bytes:
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1"),
    )


def _write(path: Path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)
    return _sha256(data)


def _exact_committed_files(repo: Path, commit: str, selected: tuple[str, ...]) -> dict[str, bytes]:
    algorithm = _git(repo, "rev-parse", "--show-object-format=storage").decode("ascii").strip()
    widths = {"sha1": 40, "sha256": 64}
    if algorithm not in widths or not re.fullmatch(f"[0-9a-f]{{{widths[algorithm]}}}", commit):
        raise ValueError("writer probe requires an exact Git commit")
    if _git(repo, "cat-file", "-t", commit).strip() != b"commit":
        raise ValueError("writer probe source must be a commit")
    paths = {
        path.decode("ascii"): tuple(header.decode("ascii").split())
        for entry in _git(repo, "ls-tree", "-rz", "--full-tree", commit, "--", *selected).split(
            b"\0"
        )
        if entry
        for header, path in (entry.split(b"\t", 1),)
    }
    files = {}
    for name in selected:
        mode, kind, oid = paths[name]
        if mode not in {"100644", "100755"} or kind != "blob":
            raise ValueError(f"writer probe requires a regular committed file: {name}")
        raw = _git(repo, "cat-file", "blob", oid)
        git_header = f"blob {len(raw)}\0".encode("ascii")
        if hashlib.new(algorithm, git_header + raw, usedforsecurity=False).hexdigest() != oid:
            raise ValueError(f"writer probe blob identity differs: {name}")
        files[name] = raw
    return files


def _schema_files(repo: Path, commit: str) -> tuple[str, ...]:
    prefix = f"schemas/v{_SCHEMA_VERSION}"
    entries = _git(repo, "ls-tree", "-z", "--name-only", commit, f"{prefix}/").split(b"\0")
    schemas = tuple(entry.decode("ascii") for entry in entries if entry.endswith(b".schema.json"))
    if len(schemas) != 42 or any(
        re.fullmatch(r"[a-z0-9-]+\.schema\.json", Path(name).name) is None for name in schemas
    ):
        raise ValueError("writer probe requires the complete frozen v1 schema inventory")
    return schemas


def _run_suite(snapshot: Path, junit: Path) -> dict[str, int]:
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
            "pythonpath=.",
            "-p",
            "pytest_socket",
            "-p",
            "no:cacheprovider",
            "--fail-on-skip",
            "--basetemp",
            str(snapshot.parent / "pytest-writer"),
            "--junitxml",
            str(junit),
            *_TESTS,
        ],
        cwd=snapshot,
        env=dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"),
        check=True,
    )
    root = ET.parse(junit).getroot()
    if root.tag != "testsuites" or len(root) != 1 or root[0].tag != "testsuite":
        raise ValueError("unexpected publication writer JUnit suite inventory")
    counts = {path.removesuffix(".py").replace("/", "."): 0 for path in _TESTS}
    cases = root[0].findall("testcase")
    names = set()
    for case in cases:
        classname, name = case.get("classname"), case.get("name")
        if (
            classname not in counts
            or not name
            or (classname, name) in names
            or any(child.tag in {"failure", "error", "skipped"} for child in case)
        ):
            raise ValueError("publication writer probe requires distinct successful cases")
        names.add((classname, name))
        counts[classname] += 1
    if any(not count for count in counts.values()) or root[0].get("tests") != str(len(cases)):
        raise ValueError("publication writer probe did not exercise every installed consumer suite")
    return counts


def _check_compatibility(
    package: Path, files: dict[str, bytes]
) -> tuple[dict[str, bytes], dict[str, Draft202012Validator]]:
    raw_matrix = (package / _MATRIX_RESOURCE).read_bytes()
    if (
        raw_matrix != files[f"src/agent_assure/{_MATRIX_RESOURCE}"]
        or _sha256(raw_matrix) != _MATRIX_DIGEST
    ):
        raise ValueError("installed alpha compatibility matrix differs from reviewed bytes")
    matrix = load_compatibility_matrix(raw_matrix)
    cells = {}
    validators = {}
    for writer in _WRITERS:
        selected = CompatibilityKey(
            producer_package_version=_VERSION,
            writer_schema_version=_SCHEMA_VERSION,
            artifact_kind=writer.kind,
            reader_package_version=_VERSION,
        )
        cell = matrix.lookup(selected)
        if cell is None:
            raise ValueError(f"installed alpha matrix lacks exact cell for {writer.kind}")
        content = canonical_bytes(cell.model_dump(mode="json"))
        if _sha256(content) != f"sha256:{writer.cell_sha256}":
            raise ValueError(f"installed alpha compatibility cell changed for {writer.kind}")
        committed_schema = files[f"schemas/{cell.schema_resource_path}"]
        installed_schema = (package / "schema_resources" / cell.schema_resource_path).read_bytes()
        if (
            installed_schema != committed_schema
            or _sha256(installed_schema) != cell.schema_resource_digest
        ):
            raise ValueError(f"installed schema differs from committed bytes for {writer.kind}")
        decision = inspect_installed_reader_compatibility(
            producer_package_version=_VERSION,
            writer_schema_version=_SCHEMA_VERSION,
            artifact_kind=writer.kind,
            expected_matrix_digest=_MATRIX_DIGEST,
        )
        if (
            decision.key != selected
            or decision.disposition != "shape_and_integrity_only"
            or not decision.schema_integrity_verified
            or not decision.minimum_reader_satisfied
        ):
            raise ValueError(f"installed compatibility is inapplicable for {writer.kind}")
        validators[writer.contract] = Draft202012Validator(json.loads(installed_schema))
        cells[writer.contract] = content
    return cells, validators


def _record_emissions(
    snapshot: Path,
    out: Path,
    validators: dict[str, Draft202012Validator],
    cells: dict[str, bytes],
) -> None:
    writers = {writer.contract: writer for writer in _WRITERS}
    observations: dict[str, dict[str, tuple[bytes, bytes, bytes, str]]] = {
        writer.contract: {} for writer in _WRITERS
    }

    def record(contract_id: str, original: bytes, graph: V1DigestGraph) -> None:
        writer = writers[contract_id]
        if type(original) is not bytes or not 0 < len(original) <= MAX_V1_WIRE_TEXT_BYTES:
            raise ValueError(f"invalid original bytes for {contract_id}")
        wire = json.loads(original)
        facts = inspect_v1_original_content(
            original,
            expected_contract_id=contract_id,
            expected_original_sha256=_sha256(original),
            expected_projection_digest=wire["self_digest"],
        )
        if original != facts.canonical_original_bytes:
            raise ValueError(f"writer output is not canonical for {contract_id}")
        validators[contract_id].validate(wire)
        graph.assert_subject(
            contract_id=contract_id,
            instance_id=wire["instance_id"],
            scope_digest=wire["scope_digest"],
        )
        graph_wire = graph.model_dump(mode="json")
        if graph_wire != wire["digest_graph"] or not graph.nodes:
            raise ValueError(
                f"writer graph is missing or differs from exact original for {contract_id}"
            )
        if writer.kind == "channel-artifact-manifest":
            label = wire["target"]["channel"]
        elif writer.kind == "channel-publication-receipt":
            label = wire["publication"]["target"]["channel"]
        else:
            (label,) = writer.samples
        if label not in writer.samples or label in observations[contract_id]:
            raise ValueError(f"unexpected or duplicate writer observation: {contract_id}/{label}")
        observations[contract_id][label] = (
            original,
            facts.projection_bytes,
            canonical_bytes(graph_wire),
            facts.projection_digest,
        )

    # The snapshot contains only the selected tests and fixed support files.
    # The fixture calls the installed consumers with synthetic inputs and resolver.
    directory = snapshot.parent / "writer-fixture"
    directory.mkdir()
    sys.path.insert(0, str(snapshot))
    import pytest_socket

    pytest_socket.disable_socket()
    try:
        import_module(_RUNTIME_FIXTURE).record_writer_fixture(record, directory=directory)
    finally:
        pytest_socket.enable_socket()
        sys.path.remove(str(snapshot))

    for writer in _WRITERS:
        samples = observations[writer.contract]
        if set(samples) != set(writer.samples):
            raise ValueError(f"incomplete executed writer observations for {writer.contract}")
        folder = out / writer.scope / writer.kind
        _write(folder / "compatibility-cell.json", cells[writer.contract])
        projections = {}
        graphs = {}
        emissions = {}
        for sample in writer.samples:
            original, projection, graph, digest = samples[sample]
            original_name = f"{sample}.original.json"
            projection_name = f"{sample}.projection.json"
            graph_name = f"{sample}.graph.json"
            emissions[sample] = {
                "file": original_name,
                "sha256": _write(folder / original_name, original),
                "size": len(original),
                "projection_digest": digest,
            }
            projections[sample] = {
                "file": projection_name,
                "sha256": _write(folder / projection_name, projection),
                "projection_digest": digest,
            }
            graphs[sample] = {"file": graph_name, "sha256": _write(folder / graph_name, graph)}
        for name, inventory in (
            ("projections", projections),
            ("graphs", graphs),
            ("emissions", emissions),
        ):
            _write(
                folder / f"{name}.json",
                canonical_bytes({"contract_id": writer.contract, name: inventory}),
            )

    for scope in ("prepare", "read-back"):
        rows = sorted(
            (_TICKET, writer.entry_point, writer.contract)
            for writer in _WRITERS
            if writer.scope == scope
        )
        _write(out / scope / "writer-inventory.json", canonical_bytes({"writers": rows}))


def _probe(repo: Path, commit: str, tree: str, scratch: Path, out: Path) -> None:
    root = Path(sys.prefix).resolve(strict=True)
    if (
        not sys.flags.isolated
        or sys.prefix == sys.base_prefix
        or root.is_relative_to(repo)
        or out.is_relative_to(repo)
        or scratch.is_relative_to(repo)
        or Path.cwd().resolve() != scratch
        or any(Path(path).resolve().is_relative_to(repo) for path in sys.path)
    ):
        raise ValueError(
            "publication writer probe requires isolated installed Python outside source"
        )
    distribution = metadata.distribution("agent-assure")
    package = Path(str(distribution.locate_file("agent_assure"))).resolve(strict=True)
    if distribution.version != _VERSION or not package.is_relative_to(root):
        raise ValueError("publication writer probe requires the installed alpha distribution")
    source_modules = tuple(f"alpha_publication_{name}.py" for name in _COMPONENTS)
    files = _exact_committed_files(
        repo,
        commit,
        (
            *_TESTS,
            *_FIXTURES,
            *_schema_files(repo, commit),
            *(f"src/agent_assure/{name}" for name in source_modules),
            f"src/agent_assure/{_MATRIX_RESOURCE}",
        ),
    )
    installed = {}
    for name in source_modules:
        source = f"src/agent_assure/{name}"
        module = import_module(f"agent_assure.{name.removesuffix('.py')}")
        if module.__file__ is None or Path(module.__file__).resolve(strict=True) != package / name:
            raise ValueError(
                f"publication writer module loaded outside the installed wheel: {name}"
            )
        data = (package / name).read_bytes()
        if data != files[source]:
            raise ValueError(f"installed publication writer differs from exact source: {name}")
        installed[source] = _sha256(data)

    snapshot = scratch / "source-free-writer-tests"
    staged = {
        name: _write(snapshot / name, raw)
        for name, raw in files.items()
        if not name.startswith("src/")
    }
    cells, schemas = _check_compatibility(package, files)
    out.mkdir()
    junit = out / "installed-publication-writers.xml"
    results = _run_suite(snapshot, junit)
    _record_emissions(snapshot, out, schemas, cells)
    _write(
        out / "installed-publication-writers.json",
        canonical_bytes(
            {
                "format": "agent-assure-s4-installed-publication-writers/1",
                "authorization_effect": "none",
                "review_mode": "maintainer_development",
                "independent_review": "NO_INDEPENDENT_REVIEW",
                "commit": commit,
                "tree": tree,
                "package_version": distribution.version,
                "installed_module_sha256": installed,
                "test_snapshot_sha256": staged,
                "compatibility_matrix_sha256": _MATRIX_DIGEST,
                "tests_by_module": results,
                "junit_sha256": _sha256(junit.read_bytes()),
            }
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    repo = args.repo.resolve(strict=True)
    if (
        _git(repo, "rev-parse", "--verify", "--end-of-options", f"{args.commit}^{{tree}}")
        .decode("ascii")
        .strip()
        != args.tree
    ):
        parser.error("exact writer probe commit does not match the supplied tree")
    _probe(repo, args.commit, args.tree, args.scratch.resolve(strict=True), args.out.resolve())


if __name__ == "__main__":
    main()
