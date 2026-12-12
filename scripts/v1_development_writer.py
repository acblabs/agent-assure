"""Prepare and check Revision 6.6 development-only writer decisions offline.

CI supplies measurements of the complete contract and successful technical checks.
Preparing a proposal grants no authority. For verification, the caller supplies
current measurements, the actual execution context, and permitted record digests
from its independently authenticated and unrevoked owner decision.
With --output, stdout reports the purpose-specific digest of the saved record.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import Field, TypeAdapter, model_validator

from scripts.v1_development_wire import FrozenStrictModel, canonical_bytes, json_object, json_value

WRITER_PURPOSE = "contract-development-acceptance/v1"
_DOMAIN = b"agent-assure:contract-development-acceptance/v1\x00"
_MAX_RECORD_BYTES = 128 * 1024
_Digest = Annotated[str, Field(pattern=r"^sha256:[0-9a-f]{64}$", min_length=71, max_length=71)]
_GitOid = Annotated[str, Field(pattern=r"^([0-9a-f]{40}|[0-9a-f]{64})$")]
_Ticket = Annotated[str, Field(pattern=r"^V1-[A-Z0-9]+-[0-9]{2}$", max_length=64)]
# Logical entry points are exact identifiers, never globs or host filesystem paths.
_Name = Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.:/-]*$", max_length=256)]


class WriterMeasurements(FrozenStrictModel):
    """Independently measured bindings for one writer of one complete contract.

    The schema digest covers all original bytes. The graph manifest covers the
    effective transitive dependency identities and projections; its digest includes
    dependencies in unchanged modules. The emitted-record digest binds the complete
    byte inventory. Evidence covers field bounds, schema/DAG and compatibility tests,
    installed-wheel round trips, affected regressions, and their passing results.
    """

    writer_ticket: _Ticket
    writer: _Name
    contract_id: Annotated[str, Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*/v[1-9][0-9]*$")]
    schema_version: _Name
    source_commit: _GitOid
    source_tree: _GitOid
    dependency_lock_digest: _Digest
    toolchain_digest: _Digest
    wheel_digest: _Digest
    schema_bytes_digest: _Digest
    canonical_projection_digest: _Digest
    dependency_graph_digest: _Digest
    compatibility_entry_digest: _Digest
    emitted_record_inventory_digest: _Digest
    verification_evidence_digest: _Digest
    verification_result: Literal["passed"]

    @classmethod
    def read(cls, data: bytes) -> Self:
        return cls.model_validate(json_object(data, label="writer measurements"))


class DevelopmentUse(FrozenStrictModel):
    """A named software integration. These fields are separate from wire consumer_id."""

    ticket: _Ticket
    consumer: _Name
    execution_path: _Name


_Uses = Annotated[tuple[DevelopmentUse, ...], Field(min_length=1, max_length=128)]


class DevelopmentWriterRecord(FrozenStrictModel):
    purpose: Literal["contract-development-acceptance/v1"]
    issuer: Literal["acblabs"]
    competence: Literal["schema_compatibility"]
    approval_mode: Literal["maintainer_development"]
    review_limitation: Literal["NO_INDEPENDENT_REVIEW"]
    authorization_effect: Literal["named_development_integration_only"]
    measurements: WriterMeasurements
    permitted_uses: _Uses

    @model_validator(mode="after")
    def require_unique_sorted_uses(self) -> Self:
        uses = [(use.ticket, use.consumer, use.execution_path) for use in self.permitted_uses]
        if uses != sorted(set(uses)):
            raise ValueError("permitted development uses must be unique and sorted")
        return self


def build_writer_record(
    measured: WriterMeasurements, consumers: tuple[DevelopmentUse, ...]
) -> bytes:
    """Produce canonical proposal bytes. The owner may accept several digests at once."""
    record = DevelopmentWriterRecord(
        purpose="contract-development-acceptance/v1",
        issuer="acblabs",
        competence="schema_compatibility",
        approval_mode="maintainer_development",
        review_limitation="NO_INDEPENDENT_REVIEW",
        authorization_effect="named_development_integration_only",
        measurements=measured,
        permitted_uses=tuple(
            sorted(consumers, key=lambda u: (u.ticket, u.consumer, u.execution_path))
        ),
    )
    return canonical_bytes(record.model_dump(mode="json"))


def writer_record_digest(record: bytes) -> str:
    return "sha256:" + hashlib.sha256(_DOMAIN + record).hexdigest()


def verify_writer_acceptance(
    record: bytes,
    measured: WriterMeasurements,
    *,
    accepted_record_digests: frozenset[str],
    consumer: DevelopmentUse,
    operation: str,
) -> str:
    """Check scoped development use. The caller selects the *actual* operation.

    The accepted digests must come from an authenticated maintainer decision with
    this competence and purpose. The caller separately checks batch authorization.
    A local build, CI pass, or candidate-supplied owner label supplies none of these.
    """
    if operation != "development_integration":
        raise ValueError("this record only permits development_integration")
    if not record or len(record) > _MAX_RECORD_BYTES:
        raise ValueError("invalid writer record size")
    digest = writer_record_digest(record)
    if digest not in accepted_record_digests:
        raise ValueError("writer record is absent from the trusted acceptance set")
    fields = json_object(record, max_bytes=_MAX_RECORD_BYTES, label="writer record")
    parsed = DevelopmentWriterRecord.model_validate_json(canonical_bytes(fields))
    if record != canonical_bytes(parsed.model_dump(mode="json")):
        raise ValueError("writer record must be unambiguous RFC 8785 canonical JSON")
    if parsed.measurements != measured:
        raise ValueError("writer measurements changed since acceptance")
    if consumer not in parsed.permitted_uses:
        raise ValueError("development consumer or execution path is outside accepted scope")
    return digest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--measurements", type=Path, required=True)
    parser.add_argument("--uses", type=Path, required=True, help="JSON array of development uses")
    parser.add_argument(
        "--output", type=Path, help="save a new canonical JSON file and print its digest on stdout"
    )
    args = parser.parse_args()
    try:
        measured = WriterMeasurements.read(args.measurements.read_bytes())
        uses = json_value(args.uses.read_bytes(), max_bytes=_MAX_RECORD_BYTES, label="writer uses")
        consumers = TypeAdapter(_Uses).validate_json(canonical_bytes(uses))
        record = build_writer_record(measured, consumers)
        if args.output is None:
            sys.stdout.buffer.write(record)
        else:
            with args.output.open("xb") as output:
                output.write(record)
            print(writer_record_digest(record))
    except (OSError, ValueError) as error:
        parser.exit(2, f"writer evidence rejected: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
