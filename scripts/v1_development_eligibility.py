"""Validate the technical interfaces and package boundaries selected for development."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, model_validator

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.v1_development_wire import (  # noqa: E402
    FrozenStrictModel,
    canonical_bytes,
    json_object,
)

REGISTRY = ROOT / "docs/governance/v1/revision-6.6/eligibility.json"
TICKET_PATTERN = r"^V1-[A-Z0-9]+-[0-9]{2}$"
Ticket = Annotated[str, Field(pattern=TICKET_PATTERN)]
Package = Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9]*-[A-Z0-9]+$")]


class PackageEntry(FrozenStrictModel):
    inputs: list[Package]
    development: bool


class TicketEntry(FrozenStrictModel):
    inputs: list[Ticket]
    packages: dict[Package, PackageEntry]


class Eligibility(FrozenStrictModel):
    format: Literal["agent-assure-development-eligibility/1"]
    tickets: dict[Ticket, TicketEntry]

    @model_validator(mode="after")
    def check_boundaries(self) -> Eligibility:
        package_owners: set[str] = set()
        for ticket, entry in self.tickets.items():
            if ticket in entry.inputs or len(entry.inputs) != len(set(entry.inputs)):
                raise ValueError(f"invalid or repeated ticket dependency for {ticket}")
            for name, package in entry.packages.items():
                if name in package_owners:
                    raise ValueError(f"package assigned to multiple tickets: {name}")
                if name in package.inputs or len(package.inputs) != len(set(package.inputs)):
                    raise ValueError(f"invalid or repeated package dependency for {name}")
                package_owners.add(name)
        return self


def validate(document: dict[str, Any]) -> None:
    Eligibility.model_validate(document)


def ticket_digest(ticket: str, entry: dict[str, Any]) -> str:
    """Bind one protected ticket independently of other selections."""
    if re.fullmatch(TICKET_PATTERN, ticket) is None:
        raise ValueError("invalid ticket ID")
    parsed = TicketEntry.model_validate(entry)
    value = {"ticket": ticket, "entry": parsed.model_dump(mode="json")}
    data = b"agent-assure:development-eligibility/ticket-v1\x00" + canonical_bytes(value)
    return "sha256:" + hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check", "ticket-digest"])
    parser.add_argument("--registry", type=Path, default=REGISTRY)
    parser.add_argument("--ticket")
    args = parser.parse_args()
    try:
        registry = json_object(args.registry.read_bytes(), label="eligibility registry")
        validate(registry)
        if args.command == "ticket-digest":
            if args.ticket not in registry["tickets"]:
                raise ValueError("select a ticket in the reviewed registry")
            print(ticket_digest(args.ticket, registry["tickets"][args.ticket]))
        else:
            print("Development eligibility registry valid.")
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
