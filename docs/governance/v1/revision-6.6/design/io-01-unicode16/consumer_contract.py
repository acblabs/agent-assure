"""Run the Sprint 4 IO profile consumer contract against an exported source tree."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import inspect
import json
import platform
import sys
import tempfile
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import patch
from zipfile import ZipFile

LEGACY = "visibility-only/v1"
PORTABLE = "visibility-only-unicode16-nfc/v1"
FROZEN_FIXTURE_DIGESTS = {
    "manifest.json": "9089ed65e8242d31ca90726541d2fdaf6c87bdce281fddcce8fa5fd626298e67",
    "events-00000000.jsonl": "32a806f1ae498c2d4adbfd2b064027fa0bca40ef9bd441c520e9e6698b35bc24",
    "events-00000001.jsonl": "42aad8244a9a1aaa108a79e4ae986fe2b778291678f9bebc89621c486b3d15f0",
}
IO_INPUTS = (
    "requirements.lock",
    "src/agent_assure/canonical/jcs.py",
    "src/agent_assure/io_limits.py",
    "src/agent_assure/rooted_io.py",
    "src/agent_assure/streaming/v1_artifact_io.py",
    "src/agent_assure/streaming/_unicode16_nfc_profile.json",
    "src/agent_assure/streaming/_unicode16_nfc_license.txt",
)


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical_test_manifest(value: dict[str, Any]) -> bytes:
    # This fixture uses ASCII names and values and small positive integers.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def stage_fixture(root: Path, profile: str, payload: bytes, records: int = 1) -> bytes:
    root.mkdir()
    name = "events-00000000.jsonl"
    (root / name).write_bytes(payload)
    manifest = canonical_test_manifest(
        {
            "format": "agent-assure-io-fixture-manifest/1",
            "profile": profile,
            "shards": [
                {
                    "bytes": len(payload),
                    "name": name,
                    "records": records,
                    "sha256": "sha256:" + sha256(payload),
                }
            ],
            "total_bytes": len(payload),
            "total_records": records,
        }
    )
    (root / "manifest.json").write_bytes(manifest)
    return manifest


def expect_rejection(call: Callable[[], Any], errors: Any = (TypeError, ValueError)) -> None:
    try:
        result = call()
    except errors:
        return
    raise AssertionError(f"expected rejection, got {result!r}")


def readback_values(result: Any) -> tuple[Any, ...]:
    return (
        result.manifest_sha256,
        result.total_records,
        result.total_bytes,
        result.shard_count,
        result.authorization_effect,
    )


def cases(module: Any, source: Path, tmp: Path) -> list[tuple[str, Callable[[], None]]]:
    encode, verify = module.encode_fixture_record, module.verify_fixture_directory
    frozen = source / "tests/fixtures/v1/io-01/canonical"
    exact_fixture = tmp / "portable"
    name = "\U0001fa77"
    value = "\ue000\u00e9"
    exact_record = '{"\U0001fa77":"\ue000\u00e9"}\n'.encode("utf-8")
    exact_manifest = stage_fixture(exact_fixture, PORTABLE, exact_record)

    def portable_encoder() -> None:
        assert encode({name: value}, profile=PORTABLE) == exact_record

    def portable_reader() -> None:
        expected = ("sha256:" + sha256(exact_manifest), 1, len(exact_record), 1, "none")
        assert readback_values(verify(exact_fixture, profile=PORTABLE)) == expected

    def legacy_reader() -> None:
        file_digests = {
            name: sha256((frozen / name).read_bytes()) for name in FROZEN_FIXTURE_DIGESTS
        }
        assert file_digests == FROZEN_FIXTURE_DIGESTS
        expected = (
            "sha256:" + FROZEN_FIXTURE_DIGESTS["manifest.json"],
            4,
            153,
            2,
            "none",
        )
        assert readback_values(verify(frozen, profile=LEGACY)) == expected

    def required_selection_signatures() -> None:
        for entry_point in (encode, verify):
            profile = inspect.signature(entry_point).parameters["profile"]
            assert profile.kind is inspect.Parameter.KEYWORD_ONLY, entry_point.__name__
            assert profile.default is inspect.Parameter.empty, entry_point.__name__

    def require_no_fixture_open(call: Callable[[], Any]) -> None:
        with patch.object(
            module,
            "open_rooted_directory_from_filesystem_root",
            side_effect=AssertionError(
                "decoder opened the fixture root before rejecting selection"
            ),
        ) as opener:
            expect_rejection(call)
            opener.assert_not_called()

    def mismatch(path: Path, profile: str) -> None:
        with patch.object(
            module.RootedDirectoryDescriptor,
            "read_file_bounded",
            side_effect=AssertionError("decoder opened a shard before rejecting manifest profile"),
        ) as opener:
            expect_rejection(lambda: verify(path, profile=profile), ValueError)
            opener.assert_not_called()

    def stage_rejected_repertoire(
        label: str, text: str, field: str
    ) -> tuple[dict[str, str | int], Path]:
        sample: dict[str, str | int] = {text: 1} if field == "name" else {"text": text}
        if field == "name":
            raw = ('{"' + text + '":1}\n').encode("utf-8")
        else:
            raw = ('{"text":"' + text + '"}\n').encode("utf-8")
        root = tmp / f"{label}-{field}"
        stage_fixture(root, PORTABLE, raw)
        return sample, root

    def missing_shard() -> None:
        path = tmp / "missing-shard"
        stage_fixture(path, PORTABLE, exact_record)
        (path / "events-00000000.jsonl").unlink()
        expect_rejection(lambda: verify(path, profile=PORTABLE), (OSError, ValueError))

    def crlf_record() -> None:
        path = tmp / "crlf"
        stage_fixture(path, PORTABLE, exact_record[:-1] + b"\r\n")
        expect_rejection(lambda: verify(path, profile=PORTABLE), ValueError)

    def oversize_count() -> None:
        path = tmp / "too-many-records"
        stage_fixture(path, PORTABLE, exact_record, records=4097)
        with patch.object(
            module.RootedDirectoryDescriptor,
            "read_file_bounded",
            side_effect=AssertionError("decoder opened a shard before rejecting record total"),
        ) as opener:
            expect_rejection(lambda: verify(path, profile=PORTABLE), ValueError)
            opener.assert_not_called()

    checks = [
        ("portable_encoder_exact_utf8_lf", portable_encoder),
        ("portable_reader_exact_readback", portable_reader),
        ("legacy_reader_frozen_bytes", legacy_reader),
        (
            "entry_points_declare_required_keyword_profile",
            required_selection_signatures,
        ),
        (
            "encoder_requires_keyword_profile",
            lambda: expect_rejection(lambda: encode({"event": 1})),
        ),
        (
            "reader_requires_keyword_profile",
            lambda: require_no_fixture_open(lambda: verify(frozen)),
        ),
        (
            "encoder_rejects_positional_profile",
            lambda: expect_rejection(lambda: encode({}, PORTABLE)),
        ),
        (
            "reader_rejects_positional_profile",
            lambda: require_no_fixture_open(lambda: verify(frozen, PORTABLE)),
        ),
        (
            "encoder_rejects_legacy_profile",
            lambda: expect_rejection(lambda: encode({"event": 1}, profile=LEGACY)),
        ),
        (
            "reader_rejects_legacy_manifest_for_portable_profile",
            lambda: mismatch(frozen, PORTABLE),
        ),
        (
            "reader_rejects_portable_manifest_for_legacy_profile",
            lambda: mismatch(exact_fixture, LEGACY),
        ),
        ("reader_rejects_missing_shard", missing_shard),
        ("reader_rejects_crlf_record", crlf_record),
        ("reader_rejects_4097_records_before_open", oversize_count),
    ]
    for label, profile in (("unknown", "unspecified/v1"), ("wrong_type", 16)):
        checks.append(
            (
                f"encoder_rejects_{label}_profile",
                lambda profile=profile: expect_rejection(lambda: encode({}, profile=profile)),
            )
        )
        checks.append(
            (
                f"reader_rejects_{label}_profile_before_open",
                lambda profile=profile: require_no_fixture_open(
                    lambda: verify(frozen, profile=profile)
                ),
            )
        )
    for label, text in (
        ("excluded_todhri_composed", "\U000105c9"),
        ("excluded_todhri_decomposed", "\U000105d2\u0307"),
        ("unassigned_unicode16", "\u0378"),
        ("admitted_non_nfc", "e\u0301"),
    ):
        for field in ("name", "value"):
            sample, root = stage_rejected_repertoire(label, text, field)
            checks.append(
                (
                    f"encoder_rejects_{label}_{field}",
                    lambda sample=sample: expect_rejection(
                        lambda: encode(sample, profile=PORTABLE), ValueError
                    ),
                )
            )
            checks.append(
                (
                    f"reader_rejects_{label}_{field}",
                    lambda root=root: expect_rejection(
                        lambda: verify(root, profile=PORTABLE), ValueError
                    ),
                )
            )
    return checks


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tree", required=True)
    parser.add_argument("--source-archive", type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("run without optimization so the contract assertions execute")
    source = args.source_root.resolve()
    measured_inputs = {name: sha256((source / name).read_bytes()) for name in IO_INPUTS}
    archive_digest = None
    if args.source_archive is not None:
        with ZipFile(args.source_archive) as archive:
            if archive.comment.decode("ascii") != args.commit:
                raise ValueError("Git archive comment differs from the recorded source commit")
            for name, digest in measured_inputs.items():
                if sha256(archive.read(name)) != digest:
                    raise ValueError(f"exported source differs from Git archive: {name}")
        archive_digest = sha256(args.source_archive.read_bytes())
    sys.path.insert(0, str(source / "src"))
    module = importlib.import_module("agent_assure.streaming.v1_artifact_io")
    expected_module = source / "src/agent_assure/streaming/v1_artifact_io.py"
    if Path(module.__file__).resolve() != expected_module:
        raise ValueError(f"fixture module did not load from the reviewed source: {module.__file__}")

    results = {}
    with tempfile.TemporaryDirectory(prefix="io-profile-", dir=args.report.resolve().parent) as tmp:
        for name, run in cases(module, source, Path(tmp)):
            try:
                run()
            except Exception as exc:
                results[name] = {
                    "outcome": "failed",
                    "detail": f"{type(exc).__name__}: {exc}",
                }
            else:
                results[name] = {"outcome": "passed"}
    failed = sum(result["outcome"] == "failed" for result in results.values())
    report = {
        "authorization_effect": "none",
        "review_mode": "maintainer_development",
        "independent_review": "NO_INDEPENDENT_REVIEW",
        "source_commit": args.commit,
        "source_tree": args.tree,
        "source_inputs_sha256": measured_inputs,
        "source_archive_sha256": archive_digest,
        "consumer_contract_sha256": sha256(Path(__file__).read_bytes()),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "unicode_data": unicodedata.unidata_version,
        "passed": len(results) - failed,
        "failed": failed,
        "results": results,
    }
    with args.report.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(f"{report['passed']} passed, {failed} failed")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
