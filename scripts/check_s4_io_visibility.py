"""Qualify the Unicode 16 visibility-only fixture profile from an exact Git checkout."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import platform
import subprocess
import sys
import tempfile
import unicodedata
from bisect import bisect_right
from pathlib import Path
from urllib.request import urlopen

from jsonschema import Draft202012Validator

DESIGN = "docs/governance/v1/revision-6.6/design/io-01-unicode16"
MODULE = "src/agent_assure/streaming/v1_artifact_io.py"
RESOURCE = "src/agent_assure/streaming/_unicode16_nfc_profile.json"
PROFILE = "visibility-only-unicode16-nfc/v1"
PROFILE_SHA256 = "9005de127ac14ffbc8959158e274b40e246e41707ef4d8afd7ec9e1a9a11aa69"
CORPUS_SHA256 = "d811971453e7075e1ad56fb1b301eece5aa80757b81f6156e74a1bfb3ae5ceb1"
CORPUS_COUNTS = {"admitted_nfc": 68_334, "admitted_non_nfc": 30_851, "out_of_repertoire": 640}
UNIQUE_TEXTS = 37_505
CORPUS_URL = "https://www.unicode.org/Public/16.0.0/ucd/NormalizationTest.txt"
CORPUS_BYTES = 2_798_671
ROOT = Path(__file__).resolve().parents[1]
FOCUSED_TESTS = (
    "tests/unit/streaming/test_v1_artifact_io.py",
    "tests/unit/streaming/test_json_limits.py",
)
FOUNDATION_TESTS = ("tests/unit/test_rooted_io.py", "tests/unit/test_io_limits.py")
INTEGER_TESTS = tuple(
    f"tests/unit/schema/test_v1_digest_projections.py::{test}"
    for test in (
        "test_original_integer_parser_preserves_safe_boundaries",
        "test_original_unsafe_integer_rejects_before_integer_conversion",
        "test_original_integer_callback_is_closed_to_exact_decimal_tokens",
        "test_original_integer_safe_range_property",
    )
)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def pinned_file(path: Path, expected: str) -> bytes:
    raw = path.read_bytes()
    if sha(raw) != expected:
        raise ValueError(f"SHA-256 differs from the exact pin: {path}")
    return raw


def corpus_vectors(raw: bytes, ranges: list[list[int]]) -> tuple[dict[str, str], dict[str, int]]:
    starts, ends = zip(*ranges, strict=True)

    def admitted(text: str) -> bool:
        for character in text:
            scalar = ord(character)
            index = bisect_right(starts, scalar) - 1
            if index < 0 or scalar > ends[index]:
                return False
        return True

    vectors: dict[str, str] = {}
    counts = dict.fromkeys(CORPUS_COUNTS, 0)
    for line in raw.decode("utf-8").splitlines():
        body = line.partition("#")[0].strip()
        if not body or body.startswith("@"):
            continue
        forms = [
            "".join(chr(int(codepoint, 16)) for codepoint in column.split())
            for column in body.split(";")[:5]
        ]
        for text, target_index in zip(forms, (1, 1, 1, 3, 3), strict=True):
            if not admitted(text):
                result = "out_of_repertoire"
            elif text == forms[target_index]:
                result = "admitted_nfc"
            else:
                result = "admitted_non_nfc"
            counts[result] += 1
            if vectors.setdefault(text, result) != result:
                raise ValueError("contradictory Unicode corpus expectation")
    if counts != CORPUS_COUNTS or len(vectors) != UNIQUE_TEXTS:
        raise ValueError(f"unexpected Unicode corpus composition: {counts}, {len(vectors)} vectors")
    return vectors, counts


def replay_corpus(source: Path, corpus: bytes) -> tuple[int, dict[str, int]]:
    if len(corpus) != CORPUS_BYTES or sha(corpus) != CORPUS_SHA256:
        raise ValueError("official normalization corpus differs from its exact byte pin")
    profile = pinned_file(source / DESIGN / "profile.json", PROFILE_SHA256)
    pinned_file(source / RESOURCE, PROFILE_SHA256)
    vectors, counts = corpus_vectors(
        corpus, json.loads(profile)["admitted_scalar_ranges_inclusive"]
    )

    sys.path.insert(0, str(source / "src"))
    fixture = importlib.import_module("agent_assure.streaming.v1_artifact_io")
    module_file = fixture.__file__
    if module_file is None or Path(module_file).resolve() != source / MODULE:
        raise ValueError("fixture encoder did not load from the expected source export")
    for text, expectation in vectors.items():
        for record in ({text: 1}, {"value": text}):
            try:
                wire = fixture.encode_fixture_record(record, profile=PROFILE)
            except ValueError:
                if expectation == "admitted_nfc":
                    raise AssertionError(
                        f"encoder rejected a pinned NFC witness: {text!a}"
                    ) from None
            else:
                if expectation != "admitted_nfc":
                    raise AssertionError(f"encoder accepted {expectation} witness: {text!a}")
                exact_bytes = (
                    json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
                ).encode("utf-8")
                if wire != exact_bytes:
                    raise AssertionError(f"encoder changed accepted witness bytes: {text!a}")

    return len(vectors), counts


def run_tests(out: Path, name: str, tests: tuple[str, ...], *, fail_on_skip: bool) -> None:
    args = ["--fail-on-skip"] if fail_on_skip else []
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            *args,
            "--basetemp",
            str(out.parent / f"pytest-s4-io-{name}"),
            "--junitxml",
            str(out / f"{name}.xml"),
            *tests,
        ],
        cwd=ROOT,
        check=True,
    )


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(ROOT), *args])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--normalization-corpus", type=Path, help="use the pinned input offline")
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without optimization so the consumer contract assertions execute")
    out = args.out.resolve()
    out.mkdir()
    commit, tree = git("rev-parse", "HEAD", "HEAD^{tree}").decode("ascii").split()
    subprocess.run(["git", "-C", str(ROOT), "diff", "--quiet", "HEAD", "--"], check=True)
    pins = json.loads(git("show", f"HEAD:{DESIGN}/candidate-byte-pins.json"))
    candidate_pins = pins["required_candidate_bytes"]
    if len(candidate_pins) != 8:
        raise ValueError("the reviewed byte inventory must pin eight candidate files")
    for path, expected in candidate_pins.items():
        committed = git("show", f"HEAD:{path}")
        if "sha256:" + sha(committed) != expected or (ROOT / path).read_bytes() != committed:
            raise ValueError(f"candidate file differs from the reviewed exact bytes: {path}")
    manifest_schema = json.loads((ROOT / DESIGN / "fixture-manifest.schema.json").read_bytes())
    Draft202012Validator.check_schema(manifest_schema)
    validator = Draft202012Validator(manifest_schema)
    for profile in ("canonical", "unicode16-nfc"):
        manifest = ROOT / "tests/fixtures/v1/io-01" / profile / "manifest.json"
        validator.validate(json.loads(manifest.read_bytes()))
    if args.normalization_corpus is None:
        with urlopen(CORPUS_URL, timeout=30) as response:
            corpus = response.read(CORPUS_BYTES + 1)
    else:
        with args.normalization_corpus.open("rb") as stream:
            corpus = stream.read(CORPUS_BYTES + 1)

    with tempfile.TemporaryDirectory(prefix="s4-io-source-", dir=out.parent) as temporary:
        archive = Path(temporary) / "source.zip"
        git("archive", "--format=zip", "-o", str(archive), "HEAD")
        subprocess.run(
            [
                sys.executable,
                str(ROOT / DESIGN / "consumer_contract.py"),
                "--source-root",
                str(ROOT),
                "--source-archive",
                str(archive),
                "--commit",
                commit,
                "--tree",
                tree,
                "--report",
                str(out / "consumer.json"),
            ],
            cwd=ROOT,
            check=True,
        )
        archive_digest = sha(archive.read_bytes())

    count, counts = replay_corpus(ROOT, corpus)
    report = {
        "authorization_effect": "none",
        "independent_review": "NO_INDEPENDENT_REVIEW",
        "review_mode": "maintainer_development",
        "platform": platform.platform(),
        "python": platform.python_version(),
        "unicode_data": unicodedata.unidata_version,
        "source_commit": commit,
        "source_tree": tree,
        "source_archive_sha256": archive_digest,
        "dependency_lock_sha256": sha(git("show", "HEAD:requirements.lock")),
        "candidate_byte_inventory": candidate_pins,
        "normalization_corpus_sha256": CORPUS_SHA256,
        "corpus_evaluations": counts,
        "unique_wire_vectors_tested_in_both_name_and_value_positions": count,
    }
    with (out / "conformance.json").open("x", encoding="ascii", newline="\n") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(f"Replayed {count:,} distinct vectors in both JSON name and value positions")
    run_tests(out, "fixtures", FOCUSED_TESTS + INTEGER_TESTS, fail_on_skip=True)
    run_tests(out, "foundation", FOUNDATION_TESTS, fail_on_skip=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
