"""Exact test-lane identities for the nonauthorizing Sprint 3 development package.

This is test infrastructure, not a release or production compatibility policy.
The manifest admits only reviewed historical producer contracts whose original
test definitions are preserved at the pinned historical commit. Its case IDs
are exact: an omitted or newly parametrized case is never silently transferred.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

MANIFEST_PATH = Path("tests/fixtures/historical/s3e3_test_lanes.json")
DEVELOPMENT_PACKAGE = "1.0.0a3.dev0"
HISTORICAL_TAG = "v0.7.0"
HISTORICAL_TAG_OBJECT = "ea4b50bd461efd817b7dc2fa5591d06ed9599a6e"
HISTORICAL_COMMIT = "3b060f4da94f4d0d80e7ae507580fce82ef9bf96"


class LaneError(ValueError):
    """An exact lane identity cannot be established."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise LaneError(message)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        _require(key not in result, f"duplicate lane manifest JSON key: {key}")
        result[key] = value
    return result


def _digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _selector(value: object) -> bool:
    if not isinstance(value, str):
        return False
    path, separator, function = value.partition("::")
    posix = PurePosixPath(path)
    return (
        separator == "::"
        and bool(posix.parts)
        and posix.parts[0] == "tests"
        and posix.as_posix() == path
        and not posix.is_absolute()
        and posix.suffix == ".py"
        and ".." not in posix.parts
        and re.fullmatch(r"tests(?:/[A-Za-z0-9_]+)+\.py", path) is not None
        and re.fullmatch(r"test_[A-Za-z0-9_]+", function) is not None
    )


def _belongs_to_function(case: str, selector: str) -> bool:
    return case == selector or case.startswith(selector + "[") and case.endswith("]")


def function_digest(text: str, function: str) -> str:
    """Bind complete original function text including decorators; normalize newlines only."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    definitions = [
        node
        for node in ast.parse(text).body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == function
    ]
    _require(len(definitions) == 1, f"expected one reviewed test definition: {function}")
    node = definitions[0]
    start = min(entry.lineno for entry in [node, *node.decorator_list])
    _require(node.end_lineno is not None, f"missing function end: {function}")
    return _sha256("\n".join(text.split("\n")[start - 1 : node.end_lineno]).encode("utf-8"))


@dataclass(frozen=True)
class HistoricalFunction:
    selector: str
    nodeids: tuple[str, ...]
    function_sha256: str
    historical_file_sha256: str
    current_file_sha256: str
    rationale: str

    @property
    def file(self) -> str:
        return self.selector.split("::")[0]

    @property
    def function(self) -> str:
        return self.selector.split("::")[1]


@dataclass(frozen=True)
class TestLanes:
    functions: tuple[HistoricalFunction, ...]
    manifest_sha256: str

    @property
    def nodeids(self) -> tuple[str, ...]:
        return tuple(case for entry in self.functions for case in entry.nodeids)

    def verify_source(self, root: Path, *, historical: bool = False) -> None:
        files: dict[str, bytes] = {}
        for entry in self.functions:
            if entry.file not in files:
                files[entry.file] = (root / entry.file).read_bytes()
            content = files[entry.file]
            if historical:
                _require(
                    _sha256(content) == entry.historical_file_sha256,
                    f"historical test source mismatch: {entry.file}",
                )
            else:
                # Bind current module helpers/imports as well as the original
                # reviewed body. Normalize only platform checkout newlines.
                _require(
                    _sha256(content.replace(b"\r\n", b"\n").replace(b"\r", b"\n"))
                    == entry.current_file_sha256,
                    f"current reviewed module changed: {entry.file}",
                )
            _require(
                function_digest(content.decode("utf-8"), entry.function) == entry.function_sha256,
                f"reviewed test definition changed: {entry.selector}",
            )

    def partition(
        self, collected: Iterable[str], expected: Iterable[str]
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """Return applicable and historical identities, validating exact inventory."""
        seen: set[str] = set()
        historical: list[str] = []
        applicable: list[str] = []
        admitted = set(self.nodeids)
        by_function = {entry.selector: entry for entry in self.functions}
        for nodeid in collected:
            _require(nodeid not in seen, f"duplicate collected test: {nodeid}")
            seen.add(nodeid)
            # A new parameter of a reviewed function must be reviewed rather
            # than silently joining its historical lane or changing its coverage.
            function = nodeid.partition("[")[0]
            if function in by_function:
                _require(
                    nodeid in admitted,
                    f"unreviewed parameter of historical function: {nodeid}",
                )
            (historical if nodeid in admitted else applicable).append(nodeid)
        missing = set(expected).difference(seen)
        _require(not missing, f"reviewed historical test absent from collection: {sorted(missing)}")
        return tuple(applicable), tuple(historical)

    def expected_for_args(
        self, root: Path, invocation_dir: Path, selectors: Sequence[str]
    ) -> tuple[str, ...]:
        """Inventory obligation for full-suite, sharded or exact pytest paths."""
        expected: set[str] = set()
        root = root.resolve()
        for selector in selectors:
            path, separator, tail = selector.partition("::")
            target = (invocation_dir / path).resolve()
            if not target.is_relative_to(root):
                continue
            for nodeid in self.nodeids:
                node_path = root / nodeid.partition("::")[0]
                if separator:
                    if node_path == target:
                        wanted = nodeid.partition("::")[2]
                        if wanted == tail or wanted.startswith(tail + "["):
                            expected.add(nodeid)
                elif node_path.is_relative_to(target):
                    expected.add(nodeid)
        return tuple(sorted(expected))


def load_manifest(root: Path) -> TestLanes:
    data = (root / MANIFEST_PATH).read_bytes()
    raw = json.loads(data, object_pairs_hook=_unique_object)
    expected_identity = {
        "format": "agent-assure-s3e3-test-lanes/1",
        "development_package": DEVELOPMENT_PACKAGE,
        "historical_tag": HISTORICAL_TAG,
        "historical_tag_object": HISTORICAL_TAG_OBJECT,
        "historical_commit": HISTORICAL_COMMIT,
    }
    _require(
        isinstance(raw, dict)
        and set(raw) == {*expected_identity, "functions"}
        and all(raw.get(key) == value for key, value in expected_identity.items()),
        "invalid S3E.3 lane manifest identity",
    )
    functions = raw.get("functions")
    _require(isinstance(functions, list) and bool(functions), "empty lane manifest")
    result: list[HistoricalFunction] = []
    seen_selectors: set[str] = set()
    seen_cases: set[str] = set()
    file_digests: dict[str, tuple[str, str]] = {}
    for entry in functions:
        _require(
            isinstance(entry, dict)
            and set(entry)
            == {
                "selector",
                "nodeids",
                "function_sha256",
                "historical_file_sha256",
                "current_file_sha256",
                "rationale",
            },
            "invalid lane manifest entry",
        )
        selector = entry["selector"]
        nodeids = entry["nodeids"]
        rationale = entry["rationale"]
        _require(_selector(selector), f"invalid historical selector: {selector}")
        _require(selector not in seen_selectors, f"duplicate historical selector: {selector}")
        _require(
            isinstance(nodeids, list)
            and bool(nodeids)
            and all(
                isinstance(case, str) and _belongs_to_function(case, selector) for case in nodeids
            )
            and nodeids == sorted(set(nodeids)),
            f"invalid exact case inventory: {selector}",
        )
        _require(not seen_cases.intersection(nodeids), f"duplicate historical case: {selector}")
        _require(
            _digest(entry["function_sha256"])
            and _digest(entry["historical_file_sha256"])
            and _digest(entry["current_file_sha256"]),
            f"invalid historical source digest: {selector}",
        )
        _require(isinstance(rationale, str) and bool(rationale.strip()), "missing lane rationale")
        member = HistoricalFunction(
            selector,
            tuple(nodeids),
            entry["function_sha256"],
            entry["historical_file_sha256"],
            entry["current_file_sha256"],
            rationale,
        )
        digests = (member.historical_file_sha256, member.current_file_sha256)
        old_digest = file_digests.setdefault(member.file, digests)
        _require(
            old_digest == digests,
            f"conflicting reviewed file digest: {member.file}",
        )
        seen_selectors.add(selector)
        seen_cases.update(nodeids)
        result.append(member)
    _require(
        [member.selector for member in result] == sorted(seen_selectors),
        "noncanonical historical selector order",
    )
    return TestLanes(tuple(result), _sha256(data))
