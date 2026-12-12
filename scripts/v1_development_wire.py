"""Wire primitives for the protected Revision 6.6 verifier.

The isolated runtime covers RFC 8785 and plain Pydantic on the supported Python
versions. Integration additionally measures the YAML parser used for CI recipes.
Both closures are defined here independently of product imports.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, NoReturn, cast

import rfc8785
from pydantic import BaseModel, ConfigDict


class FrozenStrictModel(BaseModel):
    model_config = ConfigDict(
        strict=True,
        extra="forbid",
        validate_assignment=True,
        frozen=True,
        allow_inf_nan=False,
        hide_input_in_errors=True,
    )


def canonical_bytes(value: object) -> bytes:
    return rfc8785.dumps(cast(Any, value))


def relative_file(name: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9_./-]{1,256}", name) or any(
        part in {"", ".", ".."} for part in name.split("/")
    ):
        raise ValueError("expected a literal repository or artifact file path")
    return name


def _reject_constant(value: str) -> NoReturn:
    raise ValueError(f"non-finite JSON number: {value}")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        _reject_constant(text)
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("duplicate JSON object key")
        fields[key] = value
    return fields


def json_value(data: bytes, *, max_bytes: int = 1_048_576, label: str = "record") -> Any:
    if not isinstance(data, bytes) or not 0 < len(data) <= max_bytes:
        raise ValueError(f"{label} has invalid size")
    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except (ValueError, RecursionError) as error:
        raise ValueError(f"invalid {label} JSON: {error}") from error


def json_object(
    data: bytes, *, max_bytes: int = 1_048_576, label: str = "record"
) -> dict[str, Any]:
    value = json_value(data, max_bytes=max_bytes, label=label)
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


_RUNTIME_PACKAGES = {
    "annotated-types",
    "pydantic",
    "pydantic-core",
    "rfc8785",
    "typing-extensions",
    "typing-inspection",
}
_NAME = r"[a-zA-Z0-9]+(?:[-_.][a-zA-Z0-9]+)*"
_NUMBER = r"(?:0|[1-9][0-9]*)"
_VERSION = (
    rf"(?:[1-9][0-9]*!)?{_NUMBER}(?:\.{_NUMBER})*(?:(?:a|b|rc){_NUMBER})?"
    rf"(?:\.post{_NUMBER})?(?:\.dev{_NUMBER})?(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?"
)
_ENTRY = re.compile(
    rf"(?P<name>{_NAME})(?P<extras>\[{_NAME}(?:,{_NAME})*\])?=="
    rf"(?P<version>{_VERSION})"
    r"(?:\s*;\s*(?P<marker>(?:python_version|sys_platform)\s*"
    r"(?:==|!=|<=|>=|<|>)\s*[\"'][a-zA-Z0-9_.-]+[\"']))?"
    r"(?P<hashes>(?:\s+--hash=sha256:[0-9a-f]{64})+)"
)
_MARKER = re.compile(
    r"(python_version|sys_platform)\s*(==|!=|<=|>=|<|>)\s*([\"'])([a-zA-Z0-9_.-]+)\3"
)


def runtime_lock_digest(raw_requirements_lock: bytes, *, integration: bool = False) -> str:
    """Digest the complete hashed records of the protected verifier dependencies.

    Accept the explicit pip-compile lock grammar used by this repository: exact
    pinned versions, optional simple platform markers, and SHA-256 hashes only.
    Reject other directives (including includes, constraints, URLs and indexes).
    Hash, record and comment ordering do not change the projection. An unrelated
    well-formed package has no effect. The installed interpreter and environment
    must still be supplied by the trusted runner.
    """
    if (
        not isinstance(raw_requirements_lock, bytes)
        or not 0 < len(raw_requirements_lock) <= 4_194_304
    ):
        raise ValueError("invalid requirements lock size")
    # Only the integration path imports the parser for the reviewed CI workflow.
    packages = _RUNTIME_PACKAGES | {"pyyaml"} if integration else _RUNTIME_PACKAGES
    logical: list[str] = []
    records: dict[str, object] = {}
    seen: set[str] = set()
    for line in raw_requirements_lock.decode("ascii").splitlines():
        part = line.strip()
        if not part or part.startswith("#"):
            if logical:
                raise ValueError("interrupted lock entry")
            continue
        if part.endswith("\\"):
            logical.append(part[:-1].rstrip())
            continue
        logical.append(part)
        entry = _ENTRY.fullmatch(" ".join(logical))
        logical.clear()
        if entry is None:
            raise ValueError("unsupported or unhashed requirements lock entry")
        name = re.sub(r"[-_.]+", "-", entry["name"]).lower()
        if name in seen:
            raise ValueError(f"duplicate lock entry: {name}")
        seen.add(name)
        hashes = [token.removeprefix("--hash=") for token in entry["hashes"].split()]
        if len(hashes) != len(set(hashes)):
            raise ValueError(f"duplicate artifact hash: {name}")
        marker = None
        if entry["marker"]:
            parsed = _MARKER.fullmatch(entry["marker"])
            if parsed is None:
                raise ValueError("invalid lock marker")
            marker = [parsed[1], parsed[2], parsed[4]]
        if name in packages:
            if entry["extras"]:
                raise ValueError(f"unreviewed verifier dependency extras: {name}")
            records[name] = {
                "version": entry["version"],
                "marker": marker,
                "hashes": sorted(hashes),
            }
    if logical or set(records) != packages:
        raise ValueError("incomplete protected verifier dependency closure")
    return (
        "sha256:"
        + hashlib.sha256(
            b"agent-assure:development-verifier-runtime/v1\x00" + canonical_bytes(records)
        ).hexdigest()
    )
