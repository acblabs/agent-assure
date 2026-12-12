"""Offline policy adoption cases. All producer bytes and owner decisions are synthetic."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from scripts.v1_development_wire import canonical_bytes, json_object, runtime_lock_digest
from scripts.v1_development_writer import (
    DevelopmentUse,
    WriterMeasurements,
    build_writer_record,
    verify_writer_acceptance,
    writer_record_digest,
)

ROOT = Path(__file__).resolve().parents[3]
CONTRACTS = ("statistical-bundle-close-receipt/v1", "evidence-consumer-drain-completion/v1")
USE = DevelopmentUse(
    ticket="V1-STAT-01",
    consumer="tests.registry:read_closure",
    execution_path="isolated-registry-integration",
)


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _measurements(contract_id: str) -> WriterMeasurements:
    raw_schema = canonical_bytes(
        {"properties": {"conclusion": {"type": "string"}, "unused_field": {"type": "integer"}}}
    )
    return WriterMeasurements(
        writer_ticket="V1-STAT-01",
        writer="tests.fixtures:serialize_synthetic_registry_case",
        contract_id=contract_id,
        schema_version="1.0.0rc1",
        source_commit="1" * 40,
        source_tree="2" * 40,
        dependency_lock_digest=_digest(b"lock"),
        toolchain_digest=_digest(b"test toolchain manifest"),
        wheel_digest=_digest(b"synthetic wheel"),
        schema_bytes_digest=_digest(raw_schema),
        canonical_projection_digest=_digest(b"full projection manifest"),
        dependency_graph_digest=_digest(b"transitive projection and dependency manifest"),
        compatibility_entry_digest=_digest(b"compatibility entry"),
        emitted_record_inventory_digest=_digest(b"full emitted fixture bytes"),
        verification_evidence_digest=_digest(b"synthetic full contract and installed check report"),
        verification_result="passed",
    )


def _verify(
    record: bytes,
    measurements: WriterMeasurements,
    accepted: frozenset[str],
    use: DevelopmentUse = USE,
    operation: str = "development_integration",
) -> str:
    return verify_writer_acceptance(
        record, measurements, accepted_record_digests=accepted, consumer=use, operation=operation
    )


def test_ci_proposes_and_owner_accepts_exact_writer_cases(tmp_path: Path) -> None:
    measured = _measurements(CONTRACTS[0])
    measurements_path = tmp_path / "measurements.json"
    uses_path = tmp_path / "uses.json"
    measurements_path.write_text(measured.model_dump_json(), encoding="utf-8")
    uses_path.write_bytes(canonical_bytes([USE.model_dump(mode="json")]))
    command = [
        sys.executable,
        "-m",
        "scripts.v1_development_writer",
        "--measurements",
        str(measurements_path),
        "--uses",
        str(uses_path),
    ]
    record = subprocess.run(command, capture_output=True, check=True, cwd=ROOT).stdout
    assert record == build_writer_record(measured, (USE,))
    destination = tmp_path / "proposed.json"
    write_file = [*command, "--output", str(destination)]
    saved = subprocess.run(write_file, capture_output=True, check=True, cwd=ROOT)
    assert destination.read_bytes() == record
    assert saved.stdout.decode("ascii").strip() == writer_record_digest(record)
    assert subprocess.run(write_file, capture_output=True, cwd=ROOT).returncode != 0
    # A clean local install and a generated entry convey no maintainer acceptance.
    with pytest.raises(ValueError, match="trusted acceptance set"):
        _verify(record, measured, frozenset())
    second = _measurements(CONTRACTS[1])
    other = build_writer_record(second, (USE,))
    batch = frozenset(map(writer_record_digest, (record, other)))
    assert _verify(record, measured, batch) == writer_record_digest(record)
    assert _verify(other, second, batch) == writer_record_digest(other)
    with pytest.raises(ValueError, match="measurements changed"):
        _verify(record, second, batch)


@pytest.mark.parametrize("contract", CONTRACTS)
def test_changed_dependency_requires_new_maintainer_acceptance(contract: str) -> None:
    measured = _measurements(contract)
    first = build_writer_record(measured, (USE,))
    current = frozenset({writer_record_digest(first)})
    changed = measured.model_copy(update={"dependency_graph_digest": _digest(b"changed upstream")})
    with pytest.raises(ValueError, match="measurements changed"):
        _verify(first, changed, current)
    revised = build_writer_record(changed, (USE,))
    with pytest.raises(ValueError, match="trusted acceptance set"):
        _verify(revised, changed, current)
    assert _verify(revised, changed, frozenset({writer_record_digest(revised)}))


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("source_commit", "9" * 40),
        ("source_tree", "9" * 40),
        ("writer", "other.serializer"),
        ("writer_ticket", "V1-STAT-05"),
        ("schema_version", "1.0.0rc2"),
        ("wheel_digest", _digest(b"rebuilt wheel")),
        ("schema_bytes_digest", _digest(b"only an unread field changed")),
        ("canonical_projection_digest", _digest(b"changed projection")),
        ("compatibility_entry_digest", _digest(b"changed reader")),
        ("dependency_lock_digest", _digest(b"other dependency lock")),
        ("toolchain_digest", _digest(b"toolchain changed")),
        ("emitted_record_inventory_digest", _digest(b"other raw output")),
        ("verification_evidence_digest", _digest(b"changed checks")),
    ],
)
def test_other_bound_inputs_invalidate_acceptance(field: str, replacement: str) -> None:
    measured = _measurements(CONTRACTS[0])
    record = build_writer_record(measured, (USE,))
    with pytest.raises(ValueError, match="measurements changed"):
        _verify(
            record,
            measured.model_copy(update={field: replacement}),
            frozenset({writer_record_digest(record)}),
        )


@pytest.mark.parametrize("field", ["ticket", "consumer", "execution_path"])
def test_unnamed_consuming_operation_denied(field: str) -> None:
    measured = _measurements(CONTRACTS[0])
    record = build_writer_record(measured, (USE,))
    other = USE.model_copy(update={field: "V1-STAT-09" if field == "ticket" else "trusted-path"})
    with pytest.raises(ValueError, match="outside accepted scope"):
        _verify(record, measured, frozenset({writer_record_digest(record)}), use=other)


@pytest.mark.parametrize(
    "operation",
    [
        "production_writer",
        "qualified_method",
        "SCHEMA-01D",
        "release",
        "preview_publication",
        "deployment",
        "protected_provenance",
        "",
        "statistical-bundle-close-receipt/v1",
    ],
)
def test_development_record_cannot_supply_other_authority(operation: str) -> None:
    measured = _measurements(CONTRACTS[0])
    record = build_writer_record(measured, (USE,))
    with pytest.raises(ValueError, match="only permits development_integration"):
        _verify(record, measured, frozenset({writer_record_digest(record)}), operation=operation)


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("purpose", "implementation_acceptance"),
        ("approval_mode", "qualified_admission"),
        ("review_limitation", "independent_review"),
        ("issuer", "unknown-reviewer"),
        ("authorization_effect", "publish"),
        ("competence", "release_policy_owner"),
        ("unrecognized_field", True),
    ],
)
def test_wrong_purpose_or_shape_denied_even_if_listed(field: str, invalid: Any) -> None:
    measured = _measurements(CONTRACTS[0])
    payload = json.loads(build_writer_record(measured, (USE,)))
    payload[field] = invalid
    wrong = canonical_bytes(payload)
    with pytest.raises(ValidationError):
        _verify(wrong, measured, frozenset({writer_record_digest(wrong)}))


def test_scope_is_unambiguous_and_checks_must_pass() -> None:
    measured = _measurements(CONTRACTS[0])
    other = USE.model_copy(update={"consumer": "tests.other:read"})
    assert build_writer_record(measured, (USE, other)) == build_writer_record(
        measured, (other, USE)
    )
    for invalid_scope in [(), (USE, USE)]:
        with pytest.raises(ValidationError):
            build_writer_record(measured, invalid_scope)
    with pytest.raises(ValidationError):
        WriterMeasurements.model_validate(
            {**measured.model_dump(), "verification_result": "failed"}
        )
    record = build_writer_record(measured, (USE,))
    ambiguous = b'{"issuer":"acblabs",' + record[1:]
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        _verify(ambiguous, measured, frozenset({writer_record_digest(ambiguous)}))


def test_publication_and_qualification_consumers_reject_development_record() -> None:
    from agent_assure.schema.v1_release import PreviewPublication, QualificationBundle

    measured = _measurements(CONTRACTS[0])
    record = build_writer_record(measured, (USE,))
    assert _verify(record, measured, frozenset({writer_record_digest(record)}))

    with pytest.raises(ValidationError) as rejected:
        PreviewPublication.model_validate_json(record)
    missing = {issue["loc"] for issue in rejected.value.errors() if issue["type"] == "missing"}
    assert {("github",), ("pypi",), ("publisher_authorization",)} <= missing
    with pytest.raises(ValidationError):
        QualificationBundle.model_validate_json(record)


def test_clean_installed_wheel_is_engineering_evidence_without_publication(tmp_path: Path) -> None:
    from agent_assure.schema.v1_release import PreviewPublication

    package = "agent_assure_synthetic_writer_probe"
    version = "0.0.1.dev0"
    info = f"{package}-{version}.dist-info"
    wheel = tmp_path / f"{package}-{version}-py3-none-any.whl"
    module_bytes = b"def probe():\n    return 'local-wheel-loaded'\n"
    entries = {
        f"{package}/__init__.py": module_bytes,
        f"{info}/METADATA": (
            f"Metadata-Version: 2.1\nName: {package}\nVersion: {version}\n\n"
        ).encode("ascii"),
        f"{info}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    manifest = []
    for name, data in entries.items():
        token = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        manifest.append(f"{name},sha256={token},{len(data)}\n")
    entries[f"{info}/RECORD"] = ("".join(manifest) + f"{info}/RECORD,,\n").encode("ascii")
    with zipfile.ZipFile(wheel, "x") as archive:
        for name, data in entries.items():
            archive.writestr(zipfile.ZipInfo(name), data)
    wheel_digest = _digest(wheel.read_bytes())
    requirements = tmp_path / "requirements.txt"
    requirements.write_text(f"{package}=={version} --hash={wheel_digest}\n", encoding="ascii")
    target = tmp_path / "fresh-target"
    scratch = tmp_path / "pip-temp"
    scratch.mkdir()
    subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "pip",
            "--isolated",
            "--disable-pip-version-check",
            "--no-cache-dir",
            "install",
            "--no-index",
            "--no-deps",
            "--no-compile",
            "--only-binary=:all:",
            "--require-hashes",
            "--find-links",
            str(tmp_path),
            "--target",
            str(target),
            "-r",
            str(requirements),
        ],
        check=True,
        capture_output=True,
        cwd=tmp_path,
        env={
            **os.environ,
            "TMP": str(scratch),
            "TEMP": str(scratch),
            "TMPDIR": str(scratch),
            "PIP_CONFIG_FILE": os.devnull,
        },
    )
    # Load only the installed fixture in a fresh isolated process without site-packages.
    probe = """
import hashlib, importlib, importlib.metadata, json, sys
from pathlib import Path

target, name, info = sys.argv[1:]
sys.path.insert(0, target)
module = importlib.import_module(name)
origin = Path(module.__file__).resolve()
assert origin == (Path(target) / name / "__init__.py").resolve()
assert module.probe() == "local-wheel-loaded"
record = (Path(target) / info / "RECORD").read_bytes()
print(json.dumps([importlib.metadata.version(name), hashlib.sha256(origin.read_bytes()).hexdigest(),
                  hashlib.sha256(record).hexdigest()]))
"""
    readback = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", probe, str(target), package, info],
        check=True,
        capture_output=True,
        cwd=scratch,
    )
    installed_version, module_hash, record_hash = json.loads(readback.stdout)
    assert installed_version == version
    assert "sha256:" + module_hash == _digest(module_bytes)
    assert _digest(wheel.read_bytes()) == wheel_digest
    assert "sha256:" + record_hash == _digest((target / info / "RECORD").read_bytes())

    # Submit the facts a local clean install actually established. The preview
    # contract still needs independent channel read-backs and source closures.
    installed = {
        "installed_metadata_version": installed_version,
        "installed_record_digest": "sha256:" + record_hash,
    }
    with pytest.raises(ValidationError) as rejected:
        PreviewPublication.model_validate(installed)
    missing = {issue["loc"] for issue in rejected.value.errors() if issue["type"] == "missing"}
    assert {
        ("github",),
        ("pypi",),
        ("publisher_authorization",),
        ("source_ticket_closure",),
        ("verifier",),
    } <= missing
    assert not any(
        issue["loc"] in {(key,) for key in installed} for issue in rejected.value.errors()
    )


def test_runtime_consumer_projection_is_separate_from_development_scope() -> None:
    from agent_assure.schema.v1_evidence import EvidenceConsumerProjection, consumer_instance_digest

    original = EvidenceConsumerProjection(
        consumer_id="statistical",
        requirement_id="error_bound",
        claim_id="upper_bound",
        endpoint_id="primary",
        obligation_id=None,
    )
    changed = original.model_copy(update={"claim_id": "lower_bound"})
    assert changed.consumer_id == original.consumer_id
    assert consumer_instance_digest(original) != consumer_instance_digest(changed)
    measured = _measurements(CONTRACTS[0])
    record = build_writer_record(measured, (USE,))
    for projection in (original, changed):
        runtime_label_as_reader = USE.model_copy(update={"consumer": projection.consumer_id})
        with pytest.raises(ValueError, match="outside accepted scope"):
            _verify(
                record, measured, frozenset({writer_record_digest(record)}), runtime_label_as_reader
            )


def test_protected_writer_imports_with_the_product_unavailable() -> None:
    probe = """
import sys

class RejectProduct:
    def find_spec(self, fullname, path, target=None):
        if fullname.split('.')[0] == 'agent_assure':
            raise ImportError('candidate product packages must not supply verifier code')
        return None

sys.meta_path.insert(0, RejectProduct())
sys.path.insert(0, sys.argv[1])
from scripts.v1_development_writer import DevelopmentUse, writer_record_digest
use = DevelopmentUse(ticket='V1-STAT-01', consumer='registry', execution_path='synthetic')
assert use.consumer == 'registry' and writer_record_digest(b'x').startswith('sha256:')
"""
    subprocess.run([sys.executable, "-I", "-c", probe, str(ROOT)], capture_output=True, check=True)


@pytest.mark.parametrize(
    "invalid",
    [
        b'{"x":{"a":1,"a":2}}',
        b'{"x":NaN}',
        b'{"x":1e400}',
        b'["not-an-object"]',
        b'{"bad":"\xff"}',
        b"x" * 65,
    ],
)
def test_protected_json_object_decoding_fails_closed(invalid: bytes) -> None:
    with pytest.raises(ValueError):
        json_object(invalid, max_bytes=64)


def test_verifier_lock_projection_covers_exact_runtime_inputs_only() -> None:
    assert runtime_lock_digest((ROOT / "requirements.lock").read_bytes()).startswith("sha256:")
    lock = _small_verifier_lock() + b"unrelated==2.0 --hash=sha256:" + b"3" * 64 + b"\n"
    expected = runtime_lock_digest(lock)
    unrelated = lock.replace(b"unrelated==2.0", b"unrelated==2.1")
    assert unrelated != lock
    assert runtime_lock_digest(unrelated) == expected
    for changed in (
        lock.replace(b"pydantic==1.2.0", b"pydantic==1.2.1"),
        lock.replace(b"pydantic-core==1.2.0", b"pydantic-core==1.2.1"),
        lock.replace(
            b"typing-inspection==1.2.0", b'typing-inspection==1.2.0 ; python_version == "3.11"'
        ),
        lock.replace(b"1" * 64, b"9" * 64, 1),
    ):
        assert changed != lock
        assert runtime_lock_digest(changed) != expected


def _small_verifier_lock() -> bytes:
    names = [
        "rfc8785",
        "pydantic",
        "pydantic-core",
        "annotated-types",
        "typing-inspection",
        "typing-extensions",
    ]
    return b"".join(
        f"{name}==1.2.0 --hash=sha256:{'1' * 64} --hash=sha256:{'2' * 64}\n".encode("ascii")
        for name in names
    )


def test_normalized_lock_record_and_artifact_order() -> None:
    lock = _small_verifier_lock()
    reordered = b"\r\n".join(reversed(lock.splitlines()))
    reordered = reordered.replace(
        b"--hash=sha256:" + b"1" * 64 + b" --hash=sha256:" + b"2" * 64,
        b"--hash=sha256:" + b"2" * 64 + b" --hash=sha256:" + b"1" * 64,
    )
    assert runtime_lock_digest(b"# comment\n" + reordered) == runtime_lock_digest(lock)


@pytest.mark.parametrize(
    "fault",
    [
        "missing",
        "duplicate-entry",
        "duplicate-hash",
        "unhashed",
        "extras",
        "include",
        "marker",
        "specifier",
        "version",
        "unfinished",
    ],
)
def test_unreviewed_or_incomplete_lock_grammar_denied(fault: str) -> None:
    lock = _small_verifier_lock()
    first, rest = lock.split(b"\n", 1)
    faults = {
        "missing": rest,
        "duplicate-entry": lock + first.replace(b"rfc8785", b"RFC8785"),
        "duplicate-hash": lock.replace(b"2" * 64, b"1" * 64),
        "unhashed": rest + b"rfc8785==1.2.0",
        "extras": lock.replace(b"pydantic==", b"pydantic[email]=="),
        "include": lock + b"-r another.lock",
        "marker": lock.replace(b"pydantic==1.2.0", b"pydantic==1.2.0 ; unsupported"),
        "specifier": lock.replace(b"pydantic==", b"pydantic>="),
        "version": lock.replace(b"pydantic==1.2.0", b"pydantic==1!!!.."),
        "unfinished": lock + b"extra==1.2.0 " + bytes([92]),
    }
    with pytest.raises(ValueError):
        runtime_lock_digest(faults[fault])
