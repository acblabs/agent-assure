"""Canonical JSONL and bounded read-back for synthetic Sprint 4 fixtures."""

from __future__ import annotations

import json
import re
import unicodedata
from bisect import bisect_right
from dataclasses import dataclass, field
from functools import cache
from hashlib import sha256
from importlib.resources import files
from math import isfinite
from pathlib import Path
from typing import Final, Literal, TypeAlias, cast

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.normalize import ensure_nfc
from agent_assure.io_limits import BoundedFileContents, loads_json_bounded
from agent_assure.rooted_io import (
    RootedDirectoryDescriptor,
    open_rooted_directory_from_filesystem_root,
)
from agent_assure.schema.base import RFC8785_SAFE_INTEGER_MAX
from agent_assure.schema.v1_base import parse_v1_original_integer

_MANIFEST_FORMAT = "agent-assure-io-fixture-manifest/1"
FixtureProfile: TypeAlias = Literal["visibility-only/v1", "visibility-only-unicode16-nfc/v1"]
_LEGACY_PROFILE: Final = "visibility-only/v1"
_UNICODE16_PROFILE: Final = "visibility-only-unicode16-nfc/v1"
_UNICODE16_TABLE_SHA256: Final = "9005de127ac14ffbc8959158e274b40e246e41707ef4d8afd7ec9e1a9a11aa69"
_MAX_MANIFEST_BYTES = 65_536
_MAX_RECORD_BYTES = 65_536
_MAX_SHARD_BYTES = 1_048_576
_MAX_TOTAL_BYTES = 8_388_608
_MAX_SHARDS = 16
_MAX_RECORDS = 4_096
_MAX_DEPTH = 32
_MAX_STRING_BYTES = 8_192
_MAX_VALUES_AND_NAMES = 4_096
_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")

# This anchored token scan bounds allocations before the ordinary JSON parser.
# The parser still checks the grammar, escapes, duplicate names and floats.
_JSON_TOKEN = re.compile(r'[ \t\r\n,:}\]]+|"(?:[^"\\]|\\[\s\S])*"|[\[{]|[^ \t\r\n,:{}\[\]"]+')
_JSON_NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?")
_SEPARATORS = frozenset(" \t\r\n,:]}")


@dataclass(frozen=True)
class FixtureReadback:
    manifest_sha256: str
    total_bytes: int
    total_records: int
    shard_count: int
    authorization_effect: Literal["none"] = field(default="none", init=False)


@dataclass(frozen=True)
class _Shard:
    name: str
    byte_count: int
    record_count: int
    sha256: str


@cache
def _unicode16_ranges() -> tuple[tuple[int, ...], tuple[int, ...]]:
    raw = files("agent_assure.streaming").joinpath("_unicode16_nfc_profile.json").read_bytes()
    if sha256(raw).hexdigest() != _UNICODE16_TABLE_SHA256:
        raise ValueError("Unicode 16 fixture repertoire differs from its pinned SHA-256")
    limits = cast(list[list[int]], json.loads(raw)["admitted_scalar_ranges_inclusive"])
    starts, ends = zip(*limits, strict=True)
    return starts, ends


def _check_profile(profile: FixtureProfile, *, allow_legacy: bool) -> None:
    if type(profile) is not str or profile not in (_LEGACY_PROFILE, _UNICODE16_PROFILE):
        raise ValueError("unknown fixture profile")
    if profile == _LEGACY_PROFILE and not allow_legacy:
        raise ValueError("legacy fixture profile is read-only")
    if profile == _UNICODE16_PROFILE:
        if tuple(map(int, unicodedata.unidata_version.split("."))) < (14, 0, 0):
            raise ValueError("pinned fixture profile requires Unicode data 14.0.0 or newer")
        _unicode16_ranges()


def _check_unicode16_repertoire(text: str) -> None:
    if text.isascii():
        return
    # The fixed repertoire excludes all post-Unicode-14 scalars
    # that could change NFC across the supported database versions.
    starts, ends = _unicode16_ranges()
    for codepoint in map(ord, text):
        index = bisect_right(starts, codepoint) - 1
        if index < 0 or codepoint > ends[index]:
            raise ValueError(
                "fixture string contains a scalar outside the Unicode 16 fixture repertoire"
            )


def _check_json_tokens(text: str) -> None:
    offset = count = 0
    while offset < len(text):
        match = _JSON_TOKEN.match(text, offset)
        if match is None:
            raise ValueError("fixture JSON contains an incomplete token")
        offset = match.end()
        token = match[0]
        if token[0] in _SEPARATORS:
            continue
        count += 1
        if count > _MAX_VALUES_AND_NAMES:
            raise ValueError("fixture JSON exceeds the value and name count limit")
        number = _JSON_NUMBER.match(token)
        if number is not None and number.lastindex is None:
            # The JSON decoder can convert a number before rejecting trailing junk.
            parse_v1_original_integer(number[0])


def _validate_object(value: object, *, max_bytes: int, profile: FixtureProfile) -> None:
    if type(value) is not dict:
        raise ValueError("fixture JSON requires an object")
    count = text_bytes = 0

    def visit(item: object, depth: int) -> None:
        nonlocal count, text_bytes
        count += 1
        if count > _MAX_VALUES_AND_NAMES:
            raise ValueError("fixture JSON exceeds the value and name count limit")
        if type(item) is str:
            if len(item) > _MAX_STRING_BYTES:
                raise ValueError("fixture JSON string exceeds the UTF-8 byte limit")
            size = len(item.encode("utf-8"))
            if size > _MAX_STRING_BYTES:
                raise ValueError("fixture JSON string exceeds the UTF-8 byte limit")
            if profile == _UNICODE16_PROFILE:
                _check_unicode16_repertoire(item)
            ensure_nfc(item)
            # I-JSON also excludes the Unicode noncharacters (RFC 7493 §2.1).
            for codepoint in map(ord, item):
                if 0xFDD0 <= codepoint <= 0xFDEF or (codepoint & 0xFFFF) >= 0xFFFE:
                    raise ValueError("fixture JSON strings cannot contain Unicode noncharacters")
            # JSON escaping cannot shrink the UTF-8 bytes of a string.
            text_bytes += size
            if text_bytes > max_bytes:
                raise ValueError("fixture JSON exceeds the byte limit")
        elif type(item) is int:
            if not -RFC8785_SAFE_INTEGER_MAX <= item <= RFC8785_SAFE_INTEGER_MAX:
                raise ValueError("fixture JSON integer exceeds the RFC 8785 safe range")
        elif type(item) is float:
            if not isfinite(item):
                raise ValueError("fixture JSON number must be finite")
        elif type(item) in (dict, list):
            if depth >= _MAX_DEPTH:
                raise ValueError("fixture JSON exceeds the nesting depth limit")
            if type(item) is dict:
                for name, child in item.items():
                    if type(name) is not str:
                        raise ValueError("fixture JSON object names must be strings")
                    visit(name, depth + 1)
                    visit(child, depth + 1)
            else:
                for child in cast(list[object], item):
                    visit(child, depth + 1)
        elif item is not None and type(item) is not bool:
            raise ValueError("fixture JSON contains an unsupported value")

    visit(value, 0)


def encode_fixture_record(record: dict[str, object], *, profile: FixtureProfile) -> bytes:
    """Encode one bounded canonical JSONL object under the Unicode 16 profile."""
    _check_profile(profile, allow_legacy=False)
    _validate_object(record, max_bytes=_MAX_RECORD_BYTES, profile=profile)
    raw = canonical_bytes(record)
    if len(raw) > _MAX_RECORD_BYTES:
        raise ValueError("fixture JSONL object exceeds the byte limit")
    # A finite float can serialize as a fixed-point integer beyond the safe
    # token range. Apply the reader's token rules to the emitted bytes as well.
    _check_json_tokens(raw.decode("utf-8"))
    return raw + b"\n"


def _read_canonical_object(
    raw: bytes, *, max_bytes: int, label: str, profile: FixtureProfile
) -> dict[str, object]:
    if not 0 < len(raw) <= max_bytes:
        raise ValueError(f"{label} exceeds its byte limit or is empty")
    text = raw.decode("utf-8")
    _check_json_tokens(text)
    value: object = loads_json_bounded(text, label=label, max_depth=_MAX_DEPTH)
    _validate_object(value, max_bytes=max_bytes, profile=profile)
    if canonical_bytes(value) != raw:
        raise ValueError(f"{label} differs from its canonical bytes")
    return cast(dict[str, object], value)


def _positive_count(value: object, *, limit: int, label: str) -> int:
    if type(value) is not int or not 1 <= value <= limit:
        raise ValueError(f"{label} must be a positive integer within its limit")
    return value


def _read_manifest(raw: bytes, profile: FixtureProfile) -> tuple[list[_Shard], int, int]:
    manifest = _read_canonical_object(
        raw, max_bytes=_MAX_MANIFEST_BYTES, label="fixture manifest", profile=profile
    )
    if (
        manifest.keys() != {"format", "profile", "shards", "total_bytes", "total_records"}
        or manifest["format"] != _MANIFEST_FORMAT
        or manifest["profile"] != profile
    ):
        raise ValueError("unexpected fixture manifest format, profile or member set")
    total_bytes = _positive_count(
        manifest["total_bytes"], limit=_MAX_TOTAL_BYTES, label="total bytes"
    )
    total_records = _positive_count(
        manifest["total_records"], limit=_MAX_RECORDS, label="total records"
    )
    entries = manifest["shards"]
    if type(entries) is not list or not 1 <= len(entries) <= _MAX_SHARDS:
        raise ValueError("fixture manifest requires a bounded, nonempty shard list")
    shards = []
    for index, entry in enumerate(entries):
        name = f"events-{index:08d}.jsonl"
        if type(entry) is not dict or entry.keys() != {"name", "bytes", "records", "sha256"}:
            raise ValueError("unexpected fixture shard member set")
        if entry["name"] != name:
            raise ValueError("fixture shards require contiguous canonical names")
        digest = entry["sha256"]
        if type(digest) is not str or _SHA256.fullmatch(digest) is None:
            raise ValueError("fixture shard requires a lowercase SHA-256 digest")
        byte_count = _positive_count(entry["bytes"], limit=_MAX_SHARD_BYTES, label="shard bytes")
        record_count = _positive_count(entry["records"], limit=_MAX_RECORDS, label="shard records")
        shards.append(_Shard(name, byte_count, record_count, digest))
    if (
        sum(shard.byte_count for shard in shards) != total_bytes
        or sum(shard.record_count for shard in shards) != total_records
    ):
        raise ValueError("fixture manifest totals disagree with the declared shards")
    return shards, total_bytes, total_records


def _read_shard(directory: RootedDirectoryDescriptor, shard: _Shard) -> BoundedFileContents:
    contents = directory.read_file_bounded(
        shard.name,
        max_bytes=shard.byte_count,
        label=shard.name,
        require_single_link=True,
    )
    if len(contents.data) != shard.byte_count or "sha256:" + contents.sha256 != shard.sha256:
        raise ValueError(f"{shard.name} size or digest differs from the fixture manifest")
    return contents


def _file_identity(contents: BoundedFileContents) -> tuple[int, int, int, int]:
    return contents.device, contents.inode, contents.modified_ns, contents.changed_ns


def _verify_shard(
    directory: RootedDirectoryDescriptor, shard: _Shard, profile: FixtureProfile
) -> tuple[int, int, int, int]:
    contents = _read_shard(directory, shard)
    raw = contents.data
    offset = count = 0
    while offset < len(raw):
        if count >= shard.record_count:
            raise ValueError(f"{shard.name} contains more records than declared")
        end = raw.find(b"\n", offset, offset + _MAX_RECORD_BYTES + 1)
        if end < 0:
            raise ValueError(f"{shard.name} record exceeds its byte limit or lacks its final LF")
        _read_canonical_object(
            raw[offset:end], max_bytes=_MAX_RECORD_BYTES, label=shard.name, profile=profile
        )
        offset = end + 1
        count += 1
    if count != shard.record_count:
        raise ValueError(f"{shard.name} record count differs from the fixture manifest")
    return _file_identity(contents)


def verify_fixture_directory(root: Path, *, profile: FixtureProfile) -> FixtureReadback:
    """Verify the declared files through a pinned root using the selected profile.

    Select the profile from trusted fixture provenance. A caller that uses the
    directory after read-back needs immutable publication.
    """
    _check_profile(profile, allow_legacy=True)
    with open_rooted_directory_from_filesystem_root(root, label="fixture root") as directory:
        with directory.open_file_bounded(
            "manifest.json",
            max_bytes=_MAX_MANIFEST_BYTES,
            label="fixture manifest",
            require_single_link=True,
        ) as manifest:
            shards, total_bytes, total_records = _read_manifest(manifest.contents.data, profile)
            identities = [_verify_shard(directory, shard, profile) for shard in shards]
            # Keep only the identity from the first pass. Read one shard at a time
            # again so digest and identity changes between the passes both fail.
            for shard, identity in zip(shards, identities, strict=True):
                if _file_identity(_read_shard(directory, shard)) != identity:
                    raise ValueError(f"{shard.name} shard changed during fixture verification")
            manifest.revalidate()
            directory.revalidate_path(label="fixture root")
            return FixtureReadback(
                "sha256:" + manifest.contents.sha256, total_bytes, total_records, len(shards)
            )
