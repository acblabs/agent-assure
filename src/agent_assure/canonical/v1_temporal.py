"""Readback-only digest projections for the TEMP-01A method-local profile.

This module contains no artifact writer or compiler. Measurements are structural
and do not authenticate the caller's registry, source or observation policy.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, NoReturn

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.schema.v1_temporal import (
    MAX_TEMPORAL_CANONICAL_BYTES,
    TEMPORAL_AST_DOMAIN,
    TEMPORAL_IR_DOMAIN,
    TemporalAst,
    TemporalContractId,
    TemporalMonitorIr,
)


@dataclass(frozen=True, slots=True)
class TemporalProjectionReadback:
    contract_id: TemporalContractId
    bytes_count: int
    original_sha256: str
    projection_digest: str
    registry_digest: str


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate temporal JSON object key")
        result[key] = value
    return result


def _reject_non_integer(_: str) -> NoReturn:
    raise ValueError("temporal JSON numbers must be exact integers")


def _bounded_integer(value: str) -> int:
    if len(value.lstrip("-")) > 16:
        raise ValueError("temporal JSON integer exceeds safe integer domain")
    return int(value)


def measure_temporal_original(
    original: bytes,
    *,
    expected_contract_id: TemporalContractId,
    expected_registry_digest: str,
) -> TemporalProjectionReadback:
    """Measure exact canonical original bytes against a caller-owned registry digest.

    No payload booleans or embedded registry declarations establish authority.
    """
    if type(original) is not bytes or not 0 < len(original) <= MAX_TEMPORAL_CANONICAL_BYTES:
        raise ValueError("method-local temporal original exceeds byte bound")
    try:
        payload = json.loads(
            original.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_int=_bounded_integer,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except (RecursionError, UnicodeError) as exc:
        raise ValueError("invalid or too deeply nested temporal original") from exc
    if not isinstance(payload, dict):
        raise ValueError("method-local temporal original must be an object")

    model: TemporalAst | TemporalMonitorIr
    if expected_contract_id == "temporal-ast/v1":
        model = TemporalAst.model_validate(payload)
        domain = TEMPORAL_AST_DOMAIN
    elif expected_contract_id == "temporal-monitor-ir/v1":
        model = TemporalMonitorIr.model_validate(payload)
        domain = TEMPORAL_IR_DOMAIN
    else:
        raise ValueError("unknown method-local temporal contract")
    if model.predicate_registry_digest != expected_registry_digest:
        raise ValueError("method-local predicate registry differs from expected identity")
    projected = canonical_bytes(model.model_dump(mode="json"))
    if projected != original:
        raise ValueError("method-local temporal original is not exact canonical JSON")
    return TemporalProjectionReadback(
        expected_contract_id,
        len(original),
        "sha256:" + hashlib.sha256(original).hexdigest(),
        "sha256:" + hashlib.sha256(domain + b"\0" + original).hexdigest(),
        model.predicate_registry_digest,
    )
