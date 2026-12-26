"""Generate the proposed IO repertoire from pinned Unicode Consortium data."""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

BASE_URL = "https://www.unicode.org/Public"
PINS = {
    "14.0.0": (
        "36018e68657fdcb3485f636630ffe8c8532e01c977703d2803f5b89d6c5feafb",
        "b2c444c20730b097787fdf50bd7d6dd3fc5256ab8084f5b35b11c8776eca674c",
    ),
    "15.0.0": (
        "806e9aed65037197f1ec85e12be6e8cd870fc5608b4de0fffd990f689f376a73",
        "d5687a48c95c7d6e1ec59cb29c0f2e8b052018eb069a4371b7368d0561e12a29",
    ),
    "15.1.0": (
        "2fc713e6a31a87c4850a37fe2caffa4218180fadb5de86b43a143ddb4581fb86",
        "8875dccee2bc1a7c1fe568a3b502a9e78c9e0495afd96b6568b4294d0ed1f7e1",
    ),
    "16.0.0": (
        "ff58e5823bd095166564a006e47d111130813dcf8bf234ef79fa51a870edb48f",
        "4d4c03892dea9146d674b686e495df2d55a28d071ac474041d73518f887abddc",
    ),
}
FILES = ("UnicodeData.txt", "DerivedNormalizationProps.txt")
LIMIT = 0x110000
EXPECTED_ADMITTED_SCALARS = 292_473


@dataclass(frozen=True)
class ProfileInputs:
    assigned: bytearray
    combining: set[int]
    decomposition: dict[int, tuple[int, ...]]
    composition_operands: set[int]


def noncharacter(codepoint: int) -> bool:
    return 0xFDD0 <= codepoint <= 0xFDEF or codepoint & 0xFFFF in (0xFFFE, 0xFFFF)


def bounds(field: str) -> tuple[int, int]:
    ends = field.split("..")
    return int(ends[0], 16), int(ends[-1], 16)


def parse_ucd(data: str, properties: str) -> ProfileInputs:
    assigned = bytearray(LIMIT)
    combining: set[int] = set()
    decomposition: dict[int, tuple[int, ...]] = {}
    first: tuple[int, str, str] | None = None
    for line in data.splitlines():
        target, name, category, ccc, _, mapping, *_ = line.split(";")
        codepoint = int(target, 16)
        match name.rsplit(", ", 1)[-1]:
            case "First>":
                if first is not None or mapping:
                    raise ValueError(f"malformed UCD range at {target}")
                first = codepoint, category, ccc
                continue
            case "Last>":
                if first is None or first[1:] != (category, ccc) or mapping:
                    raise ValueError(f"malformed UCD range near {target}")
                start, _, _ = first
                first = None
            case _:
                if first is not None:
                    raise ValueError(f"unclosed UCD range near {target}")
                start = codepoint
        if category in {"Cn", "Cs"}:
            continue
        assigned[start : codepoint + 1] = b"\x01" * (codepoint - start + 1)
        if int(ccc):
            combining.update(range(start, codepoint + 1))
        if mapping and not mapping.startswith("<"):
            decomposition[codepoint] = tuple(int(item, 16) for item in mapping.split())
    if first is not None:
        raise ValueError("unclosed UCD range")

    exclusions: set[int] = set()
    for line in properties.splitlines():
        body = line.partition("#")[0].strip()
        if not body:
            continue
        span, prop, *_ = (field.strip() for field in body.split(";"))
        if prop == "Full_Composition_Exclusion":
            start, end = bounds(span)
            exclusions.update(range(start, end + 1))
    if not exclusions:
        raise ValueError("no Full_Composition_Exclusion entries")
    operands: set[int] = set()
    for codepoint, components in decomposition.items():
        if codepoint in exclusions:
            continue
        if len(components) != 2:
            raise ValueError(f"invalid composition for U+{codepoint:04X}")
        operands.update(components)
    return ProfileInputs(assigned, combining, decomposition, operands)


def spans(codepoints: list[int]) -> list[list[int]]:
    ranges: list[list[int]] = []
    for codepoint in codepoints:
        if not ranges or ranges[-1][1] != codepoint - 1:
            ranges.append([codepoint, codepoint])
        else:
            ranges[-1][1] = codepoint
    return ranges


def generate(root: Path) -> dict[str, object]:
    sources = []
    profiles = {}
    for version, pins in PINS.items():
        blobs = []
        for filename, expected in zip(FILES, pins, strict=True):
            path = root / f"{version}-{filename}"
            raw = path.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            if digest != expected:
                raise ValueError(f"unexpected data digest for {path.name}")
            sources.append(
                {
                    "file": path.name,
                    "url": f"{BASE_URL}/{version}/ucd/{filename}",
                    "sha256": digest,
                    "bytes": len(raw),
                }
            )
            blobs.append(raw.decode("utf-8"))
        profiles[version] = parse_ucd(*blobs)
    baseline = profiles["14.0.0"]
    newest = profiles["16.0.0"]
    for earlier, later in pairwise(profiles):
        assignments = zip(profiles[earlier].assigned, profiles[later].assigned, strict=True)
        for codepoint, (was_assigned, is_assigned) in enumerate(assignments):
            if was_assigned and not is_assigned:
                raise ValueError(
                    f"Unicode {later} dropped U+{codepoint:04X}, assigned in {earlier}"
                )
    for first, last in (
        (0x1100, 0x1112),
        (0x1161, 0x1175),
        (0x11A8, 0x11C2),
        (0xAC00, 0xD7A3),
    ):
        if not all(baseline.assigned[first : last + 1]):
            raise ValueError("algorithmic Hangul composition must stay inside Unicode 14")

    newly_assigned = {
        cp for cp in range(LIMIT) if newest.assigned[cp] and not baseline.assigned[cp]
    }
    reasons: dict[int, dict[str, list[str]]] = {}
    cause_counts: dict[str, set[int]] = {}
    for version, profile in profiles.items():
        for cause, points in (
            ("nonzero_canonical_combining_class", profile.combining),
            ("canonical_decomposition", set(profile.decomposition)),
            ("canonical_composition_operand", profile.composition_operands),
        ):
            for cp in points & newly_assigned:
                reasons.setdefault(cp, {}).setdefault(cause, []).append(version)
                cause_counts.setdefault(cause, set()).add(cp)
    actual = (
        len(newly_assigned),
        len(reasons),
        sorted(map(len, cause_counts.values())),
    )
    if actual != (10301, 58, [19, 20, 22]):
        raise ValueError(f"unexpected Unicode profile counts: {actual}")
    accepted = [
        cp
        for cp in range(LIMIT)
        if newest.assigned[cp] and cp not in reasons and not noncharacter(cp)
    ]
    if len(accepted) != EXPECTED_ADMITTED_SCALARS:
        raise ValueError(f"unexpected admitted scalar count: {len(accepted)}")
    return {
        "status": "proposal_requires_protected_owner_decision",
        "base_ucd": "14.0.0",
        "frozen_repertoire_ucd": "16.0.0",
        "ucd_inputs": sources,
        "newly_assigned": len(newly_assigned),
        "newly_assigned_admitted": len(newly_assigned) - len(reasons),
        "exclusion_counts_by_cause": {cause: len(points) for cause, points in cause_counts.items()},
        "newly_assigned_exclusions": [
            {"scalar": cp, "codepoint": f"U+{cp:04X}", "reasons": reasons[cp]}
            for cp in sorted(reasons)
        ],
        "admitted_scalar_count": len(accepted),
        "admitted_scalar_ranges_inclusive": spans(accepted),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ucd_directory", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = json.dumps(generate(args.ucd_directory), indent=2, sort_keys=True) + "\n"
    with args.output.open("x", encoding="ascii", newline="\n") as file:
        file.write(output)


if __name__ == "__main__":
    main()
