from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

import pytest

from agent_assure import rooted_io
from agent_assure.io_limits import BoundedFileContents, loads_json_bounded
from agent_assure.streaming import v1_artifact_io
from agent_assure.streaming.v1_artifact_io import (
    FixtureProfile,
    encode_fixture_record,
    verify_fixture_directory,
)

_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "v1" / "io-01"
_GOLDEN = _FIXTURES / "canonical"
_GOLDEN_MANIFEST_SHA256 = "sha256:9089ed65e8242d31ca90726541d2fdaf6c87bdce281fddcce8fa5fd626298e67"
_PINNED_GOLDEN = _FIXTURES / "unicode16-nfc"
_LEGACY_PROFILE: Final = "visibility-only/v1"
_PINNED_PROFILE: Final = "visibility-only-unicode16-nfc/v1"
_PINNED_GOLDEN_SHA256 = {
    "events-00000000.jsonl": (
        "sha256:2d06eae49e4ffbcf4525ef1fdf1e2929d7691bfbf0070d394dea0d3dc6f4584d"
    ),
    "events-00000001.jsonl": (
        "sha256:2cb5b8b25ab50dd27d998f80e1edb77704c1c94a366e63b4802b9bb7af631962"
    ),
    "manifest.json": "sha256:1d78854f2e7aab3af9b37bc23af01c674411a4760d36154d6e0207a98883859e",
}
_FIRST_FRAME = (
    b'{"fraction":0.125,"label":"caf\xc3\xa9","\xf0\x9f\x98\x80":"astral","\xee\x80\x80":"bmp"}\n'
)
_MAX_OBJECT_BYTES = 65_536
_MAX_SHARD_BYTES = 1_048_576
_MAX_TOTAL_BYTES = 8_388_608
_MAX_RECORDS = 4_096
_MAX_SHARDS = 16


def _sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _ascii_json(value: object) -> bytes:
    # The test manifest and generated boundary objects use only ASCII keys and values.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _manifest(
    shards: list[tuple[bytes, int]], *, profile: FixtureProfile = _PINNED_PROFILE
) -> dict[str, Any]:
    return {
        "format": "agent-assure-io-fixture-manifest/1",
        "profile": profile,
        "shards": [
            {
                "bytes": len(data),
                "name": f"events-{index:08d}.jsonl",
                "records": count,
                "sha256": _sha256(data),
            }
            for index, (data, count) in enumerate(shards)
        ],
        "total_bytes": sum(len(data) for data, _ in shards),
        "total_records": sum(count for _, count in shards),
    }


def _write_fixture(
    root: Path, shards: list[tuple[bytes, int]], *, profile: FixtureProfile = _PINNED_PROFILE
) -> None:
    for index, (data, _) in enumerate(shards):
        (root / f"events-{index:08d}.jsonl").write_bytes(data)
    (root / "manifest.json").write_bytes(_ascii_json(_manifest(shards, profile=profile)))


def _ascii_object_of_size(size: int) -> bytes:
    # Eight short strings can fill a frame without crossing the per-string limit.
    overhead = len(b'{"parts":[]}') + 8 * 2 + 7
    width, extra = divmod(size - overhead, 8)
    raw = _ascii_json({"parts": ["a" * (width + (index < extra)) for index in range(8)]})
    assert len(raw) == size
    return raw


def test_encoder_matches_independent_utf16_order_and_utf8_bytes() -> None:
    # ECMAScript orders the astral name by its leading UTF-16 surrogate before U+E000.
    record = {"\ue000": "bmp", "label": "caf\u00e9", "\U0001f600": "astral", "fraction": 0.125}
    assert encode_fixture_record(record, profile=_PINNED_PROFILE) == _FIRST_FRAME
    assert (
        encode_fixture_record({"n": 9_007_199_254_740_991}, profile=_PINNED_PROFILE)
        == b'{"n":9007199254740991}\n'
    )
    assert encode_fixture_record({"ratio": 1e30}, profile=_PINNED_PROFILE) == b'{"ratio":1e+30}\n'


@pytest.mark.parametrize(
    ("profile_args", "profile_kwargs", "error"),
    [
        pytest.param((), {}, TypeError, id="omitted"),
        pytest.param((_PINNED_PROFILE,), {}, TypeError, id="positional"),
        pytest.param((), {"profile": "unspecified/v1"}, ValueError, id="unknown"),
        pytest.param((), {"profile": 16}, ValueError, id="wrong-type"),
    ],
)
def test_invalid_profile_selection_does_not_open_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    profile_args: tuple[str, ...],
    profile_kwargs: dict[str, object],
    error: type[Exception],
) -> None:
    def unexpected_open(*args: object, **kwargs: object) -> None:
        pytest.fail("invalid profile selection reached filesystem access")

    monkeypatch.setattr(v1_artifact_io, "files", unexpected_open)
    monkeypatch.setattr(
        v1_artifact_io, "open_rooted_directory_from_filesystem_root", unexpected_open
    )
    encode: Callable[..., bytes] = encode_fixture_record
    read: Callable[..., object] = verify_fixture_directory
    with pytest.raises(error):
        encode({}, *profile_args, **profile_kwargs)
    with pytest.raises(error):
        read(tmp_path, *profile_args, **profile_kwargs)


def test_encoder_rejects_explicit_legacy_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    def unexpected_open(*args: object, **kwargs: object) -> None:
        pytest.fail("legacy encoding reached filesystem access")

    monkeypatch.setattr(v1_artifact_io, "files", unexpected_open)
    with pytest.raises(ValueError):
        encode_fixture_record({"event": 1}, profile=_LEGACY_PROFILE)


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("caf\u00e9\U0001fa77\u00e9", id="new-emoji-between-old-composites"),
        pytest.param("e\U0001fa77\u0301", id="new-emoji-separates-combining-mark"),
        pytest.param("\ue000\U0001fa77", id="private-use-and-astral-emoji"),
    ],
)
@pytest.mark.parametrize("as_name", [False, True], ids=["value", "name"])
def test_unicode16_profile_preserves_normalized_mixed_scalars(
    tmp_path: Path, text: str, as_name: bool
) -> None:
    record: dict[str, object] = {text: 1} if as_name else {"event": text}
    raw = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    assert encode_fixture_record(record, profile=_PINNED_PROFILE) == raw

    _write_fixture(tmp_path, [(raw, 1)])
    result = verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)
    assert (result.total_bytes, result.total_records, result.shard_count) == (len(raw), 1, 1)


def test_qualification_golden_unicode16_fixture_matches_independent_bytes(tmp_path: Path) -> None:
    root = tmp_path / "fixture"
    shutil.copytree(_PINNED_GOLDEN, root)
    original = {path.name: path.read_bytes() for path in root.iterdir()}
    assert {name: _sha256(data) for name, data in original.items()} == _PINNED_GOLDEN_SHA256

    result = verify_fixture_directory(root, profile=_PINNED_PROFILE)

    assert result.manifest_sha256 == _PINNED_GOLDEN_SHA256["manifest.json"]
    assert (result.total_bytes, result.total_records, result.shard_count) == (124, 3, 2)
    assert result.authorization_effect == "none"
    assert {path.name: path.read_bytes() for path in root.iterdir()} == original


def test_pinned_unicode_encoder_reproduces_golden_shards_and_manifest() -> None:
    # Mixed UTF-16 name order, newly assigned emoji, private use and composed Hangul.
    records: tuple[tuple[dict[str, object], ...], ...] = (
        (
            {"\ue000": "bmp", "\U0001fa77": "\ue000", "accent": "caf\u00e9"},
            {"syllable": "\uac01", "id": "first"},
        ),
        ({"labels": ["\U0001fa77", "\ue000", "caf\u00e9"], "id": "second"},),
    )
    shards = [
        (
            b"".join(encode_fixture_record(record, profile=_PINNED_PROFILE) for record in shard),
            len(shard),
        )
        for shard in records
    ]
    for index, (data, _) in enumerate(shards):
        path = _PINNED_GOLDEN / f"events-{index:08d}.jsonl"
        assert data == path.read_bytes()
    assert (
        _ascii_json(_manifest(shards, profile=_PINNED_PROFILE))
        == (_PINNED_GOLDEN / "manifest.json").read_bytes()
    )


@pytest.mark.parametrize(
    ("value", "diagnostic"),
    [
        pytest.param(
            "\U000105c9", "outside the Unicode 16 fixture repertoire", id="excluded-precomposed"
        ),
        pytest.param(
            "\U000105d2\u0307",
            "outside the Unicode 16 fixture repertoire",
            id="excluded-decomposed",
        ),
        pytest.param("\u0378", "outside the Unicode 16 fixture repertoire", id="unassigned"),
        pytest.param("cafe\u0301", "not NFC", id="non-nfc-admitted-scalars"),
        pytest.param("e\u0301\U0001fa77", "not NFC", id="non-nfc-before-new-emoji"),
    ],
)
@pytest.mark.parametrize("as_name", [False, True], ids=["value", "name"])
def test_pinned_unicode_profile_rejects_out_of_profile_text(
    tmp_path: Path, value: str, diagnostic: str, as_name: bool
) -> None:
    record = {value: "event"} if as_name else {"event": value}
    with pytest.raises(ValueError, match=diagnostic):
        encode_fixture_record(record, profile=_PINNED_PROFILE)

    raw = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    _write_fixture(tmp_path, [(raw, 1)], profile=_PINNED_PROFILE)
    with pytest.raises(ValueError, match=diagnostic):
        verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)


@pytest.mark.parametrize(
    ("fixture", "selected_profile"),
    [
        pytest.param(_GOLDEN, _PINNED_PROFILE, id="legacy-in-qualification"),
        pytest.param(_PINNED_GOLDEN, _LEGACY_PROFILE, id="pinned-in-legacy"),
    ],
)
def test_profile_mismatch_never_opens_a_golden_shard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fixture: Path,
    selected_profile: FixtureProfile,
) -> None:
    root = tmp_path / "fixture"
    shutil.copytree(fixture, root)
    opened = []
    real_open = rooted_io.RootedDirectoryDescriptor.open_file_bounded

    def record_open(
        directory: rooted_io.RootedDirectoryDescriptor, name: str | Path, **kwargs: Any
    ) -> rooted_io.PinnedDirectoryFile:
        opened.append(str(name))
        if str(name) != "manifest.json":
            pytest.fail("a mismatched profile reached a shard open")
        return real_open(directory, name, **kwargs)

    monkeypatch.setattr(rooted_io.RootedDirectoryDescriptor, "open_file_bounded", record_open)
    with pytest.raises(ValueError, match="manifest format, profile or member set"):
        verify_fixture_directory(root, profile=selected_profile)
    assert opened == ["manifest.json"]


def test_pinned_unicode_profile_checks_runtime_before_opening_fixture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import unicodedata

    monkeypatch.setattr(unicodedata, "unidata_version", "13.0.0")

    def unexpected_open(*args: Any, **kwargs: Any) -> None:
        pytest.fail("unsupported Unicode runtime reached the fixture directory")

    monkeypatch.setattr(
        v1_artifact_io, "open_rooted_directory_from_filesystem_root", unexpected_open
    )
    monkeypatch.setattr(v1_artifact_io, "files", unexpected_open)
    with pytest.raises(ValueError, match="requires Unicode data 14.0.0"):
        encode_fixture_record({}, profile=_PINNED_PROFILE)
    with pytest.raises(ValueError, match="requires Unicode data 14.0.0"):
        verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)


def test_pinned_unicode_profile_checks_the_resource_digest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    v1_artifact_io._unicode16_ranges.cache_clear()
    try:
        monkeypatch.setattr(v1_artifact_io, "_UNICODE16_TABLE_SHA256", "0" * 64)
        with pytest.raises(ValueError, match="differs from its pinned SHA-256"):
            encode_fixture_record({"ascii": True}, profile=_PINNED_PROFILE)
    finally:
        v1_artifact_io._unicode16_ranges.cache_clear()


def test_golden_fixture_matches_independent_exact_file_digests(tmp_path: Path) -> None:
    root = tmp_path / "fixture"
    shutil.copytree(_GOLDEN, root)
    first = (root / "events-00000000.jsonl").read_bytes()
    second = (root / "events-00000001.jsonl").read_bytes()
    manifest = (root / "manifest.json").read_bytes()

    assert first == _FIRST_FRAME + b'{"id":"first","n":9007199254740991}\n'
    assert second == b'{"id":"second","n":-9007199254740991}\n{"ratio":1e+30}\n'
    assert _sha256(first) == (
        "sha256:32a806f1ae498c2d4adbfd2b064027fa0bca40ef9bd441c520e9e6698b35bc24"
    )
    assert _sha256(second) == (
        "sha256:42aad8244a9a1aaa108a79e4ae986fe2b778291678f9bebc89621c486b3d15f0"
    )
    assert _sha256(manifest) == _GOLDEN_MANIFEST_SHA256

    verified = verify_fixture_directory(root, profile=_LEGACY_PROFILE)
    assert verified.manifest_sha256 == _GOLDEN_MANIFEST_SHA256
    assert verified.total_bytes == 153
    assert verified.total_records == 4
    assert verified.shard_count == 2
    assert verified.authorization_effect == "none"
    assert (root / "manifest.json").read_bytes() == manifest
    assert (root / "events-00000000.jsonl").read_bytes() == first
    assert (root / "events-00000001.jsonl").read_bytes() == second


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(b"{}", id="missing-lf"),
        pytest.param(b"\n", id="blank"),
        pytest.param(b"{}\n\n", id="extra-lf"),
        pytest.param(b"{}\r\n", id="crlf"),
        pytest.param(b" {}\n", id="prefix-whitespace"),
        pytest.param(b"{} \n", id="suffix-whitespace"),
        pytest.param(b"[]\n", id="array-root"),
        pytest.param(b"{}{}\n", id="two-objects"),
        pytest.param(b'{"z":0,"a":1}\n', id="unordered-keys"),
        pytest.param(b'{"a":0,"a":1}\n', id="duplicate-key"),
        pytest.param(b'{"a":0,"\\u0061":1}\n', id="escaped-duplicate-key"),
        pytest.param(b"\xef\xbb\xbf{}\n", id="utf8-bom"),
        pytest.param(b'{"a":"\xff"}\n', id="invalid-utf8"),
        pytest.param(b'{"a":"\\ud800"}\n', id="surrogate-value"),
        pytest.param(b'{"\\udfff":0}\n', id="surrogate-name"),
        pytest.param('{"a":"\ufdd0"}\n'.encode("utf-8"), id="noncharacter-value"),
        pytest.param('{"\U0001fffe":0}\n'.encode("utf-8"), id="noncharacter-name"),
        pytest.param(b'{"a":"e\xcc\x81"}\n', id="decomposed-value"),
        pytest.param(b'{"e\xcc\x81":0}\n', id="decomposed-name"),
        pytest.param(b'{"a":"\\u00e9"}\n', id="noncanonical-escaped-unicode"),
        pytest.param(b'{"n":NaN}\n', id="nan"),
        pytest.param(b'{"n":-Infinity}\n', id="infinity"),
        pytest.param(b'{"n":1e999}\n', id="finite-token-overflow"),
        pytest.param(b'{"n":1e-999}\n', id="underflow-changes-bytes"),
        pytest.param(b'{"n":9007199254740992}\n', id="unsafe-positive-integer"),
        pytest.param(b'{"n":-9007199254740992}\n', id="unsafe-negative-integer"),
        pytest.param(b'{"n":-0}\n', id="noncanonical-zero"),
        pytest.param(b'{"n":1.0}\n', id="noncanonical-whole-float"),
        pytest.param(b'{"n":' + b"9" * 8_192 + b"}\n", id="oversized-integer-token"),
    ],
)
def test_self_consistent_manifest_cannot_approve_invalid_shard_bytes(
    tmp_path: Path, raw: bytes
) -> None:
    _write_fixture(tmp_path, [(raw, 1)])

    with pytest.raises(ValueError):
        verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)


def test_unsafe_integer_prefix_is_rejected_before_json_decode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = '{"n":' + "9" * 8_192 + "x}"
    _write_fixture(tmp_path, [(text.encode("ascii") + b"\n", 1)])

    def watch_decode(value: str, **kwargs: Any) -> Any:
        if value == text:
            pytest.fail("the bounded decoder must not receive an oversized integer prefix")
        return loads_json_bounded(value, **kwargs)

    monkeypatch.setattr(v1_artifact_io, "loads_json_bounded", watch_decode)

    with pytest.raises(ValueError):
        verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)


@pytest.mark.parametrize(
    "record",
    [
        {"value": "e\u0301"},
        {"e\u0301": 0},
        {"value": "\ud800"},
        {"\udfff": 0},
        pytest.param({"value": "\ufdef"}, id="noncharacter-value"),
        pytest.param({"\U0010ffff": 0}, id="noncharacter-name"),
        {"n": 9_007_199_254_740_992},
        {"n": -9_007_199_254_740_992},
        {"n": float("inf")},
        {"n": float("nan")},
        {"n": 1e20},
    ],
)
def test_encoder_rejects_values_without_an_admissible_canonical_frame(
    record: dict[str, object],
) -> None:
    with pytest.raises(ValueError):
        encode_fixture_record(record, profile=_PINNED_PROFILE)


@pytest.mark.parametrize("at_limit", [True, False], ids=["inclusive", "one-over"])
@pytest.mark.parametrize("bound", ["object", "depth", "values", "string", "name"])
def test_record_bounds_on_both_sides(tmp_path: Path, bound: str, at_limit: bool) -> None:
    over = int(not at_limit)
    if bound == "object":
        raw = _ascii_object_of_size(_MAX_OBJECT_BYTES + over)
    elif bound == "depth":
        raw = b'{"a":' + b"[" * (31 + over) + b"0" + b"]" * (31 + over) + b"}"
    elif bound == "values":
        # Root object, member name, array and 4,093 scalars are 4,096 nodes.
        raw = b'{"a":[' + b"0," * (4_092 + over) + b"0]}"
    else:
        multibyte = "\u00e9".encode("utf-8") * 4_096 + b"a" * over
        raw = b'{"a":"' + multibyte + b'"}' if bound == "string" else b'{"' + multibyte + b'":0}'

    record = json.loads(raw)
    frame = raw + b"\n"
    _write_fixture(tmp_path, [(frame, 1)])
    if at_limit:
        assert encode_fixture_record(record, profile=_PINNED_PROFILE) == frame
        assert verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE).total_records == 1
    else:
        with pytest.raises(ValueError):
            encode_fixture_record(record, profile=_PINNED_PROFILE)
        with pytest.raises(ValueError):
            verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)


def test_shard_and_aggregate_byte_caps_are_inclusive(tmp_path: Path) -> None:
    frame = _ascii_object_of_size(_MAX_OBJECT_BYTES - 1) + b"\n"
    shard = frame * 16
    assert len(shard) == _MAX_SHARD_BYTES
    _write_fixture(tmp_path, [(shard, 16)] * 8)

    verified = verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)
    assert verified.total_bytes == _MAX_TOTAL_BYTES
    assert verified.total_records == 128


def test_aggregate_record_and_shard_count_caps_are_inclusive(tmp_path: Path) -> None:
    records_per_shard = _MAX_RECORDS // _MAX_SHARDS
    shard = b"{}\n" * records_per_shard
    _write_fixture(tmp_path, [(shard, records_per_shard)] * _MAX_SHARDS)

    verified = verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)
    assert verified.total_records == _MAX_RECORDS
    assert verified.shard_count == _MAX_SHARDS


@pytest.mark.parametrize(
    "invalid",
    [
        "wrong-format",
        "wrong-profile",
        "root-extra",
        "shard-extra",
        "no-shards",
        "too-many-shards",
        "shard-too-big",
        "aggregate-too-big",
        "too-many-records",
        "bool-shard-count",
        "bool-total-bytes",
        "negative-shard-bytes",
        "noncanonical-digest",
        "wrong-total-bytes",
        "wrong-total-records",
        "wrong-first-name",
        "duplicate-name",
        "slash-name",
        "backslash-name",
        "wrong-case-name",
        "wrong-padding-name",
    ],
)
def test_invalid_manifest_fails_before_any_shard_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, invalid: str
) -> None:
    manifest = _manifest([(b"{}\n", 1), (b"{}\n", 1)])
    entries = manifest["shards"]
    if invalid == "wrong-format":
        manifest["format"] = "agent-assure-io-fixture-manifest/2"
    elif invalid == "wrong-profile":
        manifest["profile"] = "posix-fsync-dir/v1"
    elif invalid == "root-extra":
        manifest["extra"] = 0
    elif invalid == "shard-extra":
        entries[0]["extra"] = 0
    elif invalid == "no-shards":
        manifest.update(shards=[], total_bytes=0, total_records=0)
    elif invalid == "too-many-shards":
        manifest = _manifest([(b"{}\n", 1)] * (_MAX_SHARDS + 1))
    elif invalid == "shard-too-big":
        entries[0]["bytes"] = _MAX_SHARD_BYTES + 1
        manifest["total_bytes"] = sum(entry["bytes"] for entry in entries)
    elif invalid == "aggregate-too-big":
        manifest = _manifest([(b"{}\n", 1)] * 9)
        for entry in manifest["shards"][:8]:
            entry["bytes"] = _MAX_SHARD_BYTES
        manifest["total_bytes"] = _MAX_TOTAL_BYTES + 3
    elif invalid == "too-many-records":
        entries[0]["bytes"] = 3 * _MAX_RECORDS
        entries[0]["records"] = _MAX_RECORDS
        manifest["total_bytes"] = 3 * (_MAX_RECORDS + 1)
        manifest["total_records"] = _MAX_RECORDS + 1
    elif invalid == "bool-shard-count":
        entries[0]["records"] = True
    elif invalid == "bool-total-bytes":
        manifest["total_bytes"] = True
    elif invalid == "negative-shard-bytes":
        entries[0]["bytes"] = -1
        manifest["total_bytes"] = 2
    elif invalid == "noncanonical-digest":
        entries[0]["sha256"] = entries[0]["sha256"].upper()
    elif invalid == "wrong-total-bytes":
        manifest["total_bytes"] += 1
    elif invalid == "wrong-total-records":
        manifest["total_records"] += 1
    elif invalid == "duplicate-name":
        entries[1]["name"] = entries[0]["name"]
    else:
        entries[0]["name"] = {
            "wrong-first-name": "events-00000002.jsonl",
            "slash-name": "subdir/events-00000000.jsonl",
            "backslash-name": "..\\events-00000000.jsonl",
            "wrong-case-name": "Events-00000000.jsonl",
            "wrong-padding-name": "events-0.jsonl",
        }[invalid]
    (tmp_path / "manifest.json").write_bytes(_ascii_json(manifest))
    opened = []
    real_open = rooted_io.RootedDirectoryDescriptor.open_file_bounded

    def record_open(self: rooted_io.RootedDirectoryDescriptor, name: str, **kwargs: Any) -> Any:
        opened.append(str(name))
        return real_open(self, name, **kwargs)

    monkeypatch.setattr(rooted_io.RootedDirectoryDescriptor, "open_file_bounded", record_open)

    with pytest.raises(ValueError):
        verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)
    assert opened == ["manifest.json"]


@pytest.mark.parametrize("invalid", ["duplicate", "trailing-lf", "oversize"])
def test_manifest_requires_exact_bounded_json_bytes(tmp_path: Path, invalid: str) -> None:
    _write_fixture(tmp_path, [(b"{}\n", 1)])
    path = tmp_path / "manifest.json"
    raw = path.read_bytes()
    if invalid == "duplicate":
        raw = b'{"total_bytes":3,' + raw[1:]
    elif invalid == "trailing-lf":
        raw += b"\n"
    else:
        raw += b" " * (65_537 - len(raw))
    path.write_bytes(raw)

    with pytest.raises(ValueError):
        verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)


@pytest.mark.parametrize("invalid", ["missing", "substituted", "too-long", "count", "directory"])
def test_reader_rejects_missing_or_changed_declared_shard(tmp_path: Path, invalid: str) -> None:
    shards = [(b'{"a":1}\n', 1), (b'{"b":2}\n', 2 if invalid == "count" else 1)]
    _write_fixture(tmp_path, shards)
    path = tmp_path / "events-00000001.jsonl"
    if invalid == "substituted":
        path.write_bytes(b'{"b":3}\n')
    elif invalid == "too-long":
        path.write_bytes(b'{"b":2}\n ')
    elif invalid in {"missing", "directory"}:
        path.unlink()
        if invalid == "directory":
            path.mkdir()

    with pytest.raises((OSError, ValueError)):
        verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)


@pytest.mark.parametrize("shard_index", [0, 1])
@pytest.mark.parametrize("field", ["device", "inode", "modified_ns", "changed_ns"])
def test_reader_requires_stable_declared_shard_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shard_index: int, field: str
) -> None:
    _write_fixture(tmp_path, [(b'{"a":1}\n', 1), (b'{"b":2}\n', 1)])
    changed_name = f"events-{shard_index:08d}.jsonl"
    observed = False
    read = rooted_io.RootedDirectoryDescriptor.read_file_bounded

    def read_with_changed_identity(
        lease: rooted_io.RootedDirectoryDescriptor, name: str, **kwargs: Any
    ) -> BoundedFileContents:
        nonlocal observed
        contents = read(lease, name, **kwargs)
        if name == changed_name:
            if observed:
                return replace(contents, **{field: getattr(contents, field) + 1})
            observed = True
        return contents

    monkeypatch.setattr(
        rooted_io.RootedDirectoryDescriptor, "read_file_bounded", read_with_changed_identity
    )

    with pytest.raises(ValueError, match="shard changed during fixture verification"):
        verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)


@pytest.mark.parametrize("guard", ["manifest", "root"])
def test_pinned_reader_rejects_a_failed_final_revalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, guard: str
) -> None:
    root = tmp_path / "fixture"
    shutil.copytree(_PINNED_GOLDEN, root)
    expected_shard_reads = ["events-00000000.jsonl", "events-00000001.jsonl"] * 2
    shard_reads: list[str] = []
    final_checks: list[str] = []
    read = rooted_io.RootedDirectoryDescriptor.read_file_bounded
    revalidate_manifest = rooted_io.PinnedDirectoryFile.revalidate

    def record_read(
        directory: rooted_io.RootedDirectoryDescriptor, name: str | Path, **kwargs: Any
    ) -> BoundedFileContents:
        result = read(directory, name, **kwargs)
        shard_reads.append(str(name))
        return result

    def check_manifest(file: rooted_io.PinnedDirectoryFile) -> None:
        if file.path.name == "manifest.json" and shard_reads:
            assert shard_reads == expected_shard_reads
            final_checks.append("manifest")
            if guard == "manifest":
                raise OSError("fixture manifest changed during final revalidation")
        revalidate_manifest(file)

    def check_root(directory: rooted_io.RootedDirectoryDescriptor, *, label: str) -> None:
        assert shard_reads == expected_shard_reads
        assert label == "fixture root"
        final_checks.append("root")
        raise OSError("fixture root changed during final revalidation")

    monkeypatch.setattr(rooted_io.RootedDirectoryDescriptor, "read_file_bounded", record_read)
    monkeypatch.setattr(rooted_io.PinnedDirectoryFile, "revalidate", check_manifest)
    monkeypatch.setattr(rooted_io.RootedDirectoryDescriptor, "revalidate_path", check_root)
    with pytest.raises(OSError, match=f"fixture {guard} changed during final revalidation"):
        verify_fixture_directory(root, profile=_PINNED_PROFILE)
    assert final_checks == (["manifest"] if guard == "manifest" else ["manifest", "root"])


@pytest.mark.parametrize("name", ["manifest.json", "events-00000000.jsonl"])
def test_reader_rejects_hard_linked_fixture_entry(tmp_path: Path, name: str) -> None:
    root = tmp_path / "fixture"
    root.mkdir()
    _write_fixture(root, [(b'{"event":1}\n', 1)])
    try:
        os.link(root / name, tmp_path / "other-link")
    except OSError:
        pytest.skip("hard links are unavailable in the fixture filesystem")
    with pytest.raises(ValueError, match="single-link regular file"):
        verify_fixture_directory(root, profile=_PINNED_PROFILE)


def test_one_record_cannot_span_shards(tmp_path: Path) -> None:
    _write_fixture(tmp_path, [(b'{"a":', 1), (b"1}\n", 1)])

    with pytest.raises(ValueError):
        verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)


def test_manifest_last_visibility_and_inert_unreferenced_files(tmp_path: Path) -> None:
    (tmp_path / "manifest.json.partial").write_bytes(_ascii_json(_manifest([(b"{}\n", 1)])))
    (tmp_path / "events-00000000.jsonl").write_bytes(b"{}\n")
    (tmp_path / "events-00000001.jsonl.partial").write_bytes(b' {"partial":')
    (tmp_path / "events-00000002.jsonl").write_bytes(b"not fixture input")

    with pytest.raises((OSError, ValueError)):
        verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)

    (tmp_path / "manifest.json.partial").rename(tmp_path / "manifest.json")
    verified = verify_fixture_directory(tmp_path, profile=_PINNED_PROFILE)
    assert (verified.total_bytes, verified.total_records, verified.shard_count) == (3, 1, 1)


@pytest.mark.parametrize(
    ("fixture", "profile", "manifest_sha256", "records"),
    [
        pytest.param(_GOLDEN, _LEGACY_PROFILE, _GOLDEN_MANIFEST_SHA256, 4, id="legacy"),
        pytest.param(
            _PINNED_GOLDEN,
            _PINNED_PROFILE,
            _PINNED_GOLDEN_SHA256["manifest.json"],
            3,
            id="unicode16-qualification",
        ),
    ],
)
def test_fresh_process_verifies_fixture_from_a_different_directory(
    tmp_path: Path,
    fixture: Path,
    profile: FixtureProfile,
    manifest_sha256: str,
    records: int,
) -> None:
    root = tmp_path / "fixture"
    shutil.copytree(fixture, root)
    program = (
        "import json, sys; from pathlib import Path; "
        "from agent_assure.streaming.v1_artifact_io import verify_fixture_directory; "
        "verified = verify_fixture_directory(Path(sys.argv[1]), profile=sys.argv[2]); "
        "print(json.dumps([verified.manifest_sha256, verified.total_records, "
        "verified.authorization_effect]))"
    )
    src = Path(__file__).resolve().parents[3] / "src"
    completed = subprocess.run(
        [sys.executable, "-B", "-c", program, str(root), profile],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(src)},
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    assert json.loads(completed.stdout) == [manifest_sha256, records, "none"]
