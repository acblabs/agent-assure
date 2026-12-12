from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.release_trust import v1_serialization as trust
from agent_assure.schema.run import StructuredFieldOrigin
from agent_assure.schema.v1_identity import RuntimeSignedClaim

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "tests/fixtures/v1"
CASES = FIXTURES / "trust-01a-cases.json"
SCHEMA = ROOT / "schemas/v1.0.0rc1/signature-envelope.schema.json"
SCHEMA_DIGEST = "sha256:ea60c19851499877ee01b640d61d2adbdbae99c9cdeae85cb75e1bdfba9b0c4b"
MATRIX_DIGEST = "sha256:871646cd5e417b21bcd811610c3c4d69d5a1f5e669ab2e69c8f9632e7600aff0"
_ORIGINALS = {
    "standard": (
        "sha256:feae3b8bfdad11ebb28145af6e0314f18f2ff66e86e2d15d4dd435a2ee49faec",
        "sha256:3f7528dbe8643bb63e11eb12cccd0c223e791b2457e4ad3bb38fe50691a40d2b",
    ),
    "urlsafe": (
        "sha256:d530a076052a8cc512240b0926cefa915f81fb0e503ba6e88c4655e21f8a5a01",
        "sha256:22c4abc0c54b79834bc012f3dcb0b204409854973a36102ee34c9c111f099729",
    ),
}
_KEYS = (
    trust.SuppliedPublicKey(
        "fixture-key-01",
        bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ),
    trust.SuppliedPublicKey(
        "fixture-key-02",
        bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
    ),
)
# RFC 8410 public Ed25519 SubjectPublicKeyInfo framing, from the reviewed
# *public* vector DER. No signing seeds or private-key bytes are used.
_PUBLIC_SPKI_HEADER = bytes.fromhex("302a300506032b6570032100")


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def fixture() -> dict[str, Any]:
    return json.loads(CASES.read_bytes())


def original(transport: str = "standard") -> bytes:
    return (FIXTURES / f"trust-01a-{transport}-envelope.json").read_bytes()


def read(transport: str = "standard") -> trust.RuntimeSignatureReadback:
    raw_sha, projection_sha = _ORIGINALS[transport]
    return trust.inspect_runtime_signature(
        original(transport),
        expected_original_sha256=raw_sha,
        expected_envelope_digest=projection_sha,
    )


def check(
    reader: trust.RuntimeSignatureReadback, verifier: trust.PublicSignatureVerifier
) -> trust.PublicKeyVerificationObservation:
    return trust.verify_runtime_signatures(
        reader.original_bytes,
        expected_original_sha256=reader.original_sha256,
        expected_envelope_digest=reader.envelope_digest,
        supplied_keys=_KEYS,
        verifier=verifier,
    )


@pytest.fixture
def native_verifier(tmp_path: Path) -> trust.PublicSignatureVerifier:
    """Existing native OpenSSL public-key verification, no signer or key discovery."""
    if os.name == "nt":
        executable = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
    else:
        found = shutil.which("openssl")
        if found is None:
            pytest.skip("native OpenSSL executable unavailable for public vectors")
        executable = Path(found)
    if not executable.is_file():
        pytest.skip("native OpenSSL executable unavailable for public vectors")
    public = tmp_path / "fixture-public.der"
    input_file = tmp_path / "fixture-pae.bin"
    sig_file = tmp_path / "fixture-signature.bin"

    def verify(public_key: bytes, pae: bytes, signature: bytes, /) -> None:
        public.write_bytes(_PUBLIC_SPKI_HEADER + public_key)
        input_file.write_bytes(pae)
        sig_file.write_bytes(signature)
        result = subprocess.run(
            [
                str(executable),
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(public),
                "-rawin",
                "-in",
                str(input_file),
                "-sigfile",
                str(sig_file),
            ],
            cwd=tmp_path,
            capture_output=True,
            check=False,
            timeout=15,
        )
        assert len(result.stdout) + len(result.stderr) <= 16_384
        if result.returncode != 0:
            raise ValueError("public fixture signature mathematical check failed")

    return verify


def test_public_vector_identity_and_accepted_schema() -> None:
    vectors = fixture()["public_vector_readback"]
    assert fixture()["authorization_effect"] == "none"
    assert vectors["claim_bytes"] == 3806 and vectors["pae_bytes"] == 3909
    assert (
        vectors["payload_sha256"]
        == "sha256:76693d038153d18596ac0e4e7e97c01c07b91bd5b956a927bd719d7c940f69de"
    )
    assert (
        vectors["pae_sha256"]
        == "sha256:e1fa2c1130195431484cd86c31f30e7d54d7fbe9dacf7b8794b5123f82ba8480"
    )
    assert digest(SCHEMA.read_bytes()) == SCHEMA_DIGEST
    matrix_raw = (SCHEMA.parent / "compatibility-matrix.json").read_bytes()
    assert digest(matrix_raw) == MATRIX_DIGEST
    selected = [
        row
        for row in json.loads(matrix_raw)["cells"]
        if row["artifact_kind"] == "signature-envelope"
    ]
    assert len(selected) == 1
    assert selected[0]["schema_resource_digest"] == SCHEMA_DIGEST
    assert selected[0]["disposition"] == "shape_and_integrity_only"
    validator = Draft202012Validator(json.loads(SCHEMA.read_bytes()))
    for row, transport in zip(vectors["originals"], ("standard", "urlsafe"), strict=True):
        raw = original(transport)
        assert len(raw) == row["bytes"] == 9563
        assert "sha256:" + row["sha256"] == digest(raw) == _ORIGINALS[transport][0]
        assert row["envelope_digest"] == _ORIGINALS[transport][1]
        validator.validate(json.loads(raw))
    assert [row.key_id for row in _KEYS] == [row["key_id"] for row in vectors["public_keys"]]
    for key, vector in zip(_KEYS, vectors["public_keys"], strict=True):
        assert key.public_key_bytes.hex() == vector["public_key_hex"]
        assert _PUBLIC_SPKI_HEADER + key.public_key_bytes == base64.b64decode(
            vector["public_key_spki_base64"], validate=True
        )


def test_exact_standard_and_urlsafe_transport_roundtrip() -> None:
    standard, urlsafe = read(), read("urlsafe")
    assert standard.envelope_digest != urlsafe.envelope_digest
    assert standard.original_sha256 != urlsafe.original_sha256
    assert standard.prepared == urlsafe.prepared
    assert standard.detached_signatures == urlsafe.detached_signatures
    assert (
        standard.prepared.payload_digest
        == "sha256:76693d038153d18596ac0e4e7e97c01c07b91bd5b956a927bd719d7c940f69de"
    )
    assert (
        standard.prepared.pae_digest
        == "sha256:e1fa2c1130195431484cd86c31f30e7d54d7fbe9dacf7b8794b5123f82ba8480"
    )
    assert len(standard.prepared.payload) == 3806 and len(standard.prepared.pae) == 3909
    claim = standard.prepared.claim
    assert claim.tenant_id == "fixture-only-tenant" and "é" in claim.scope_id
    assert claim.scope_id != claim.scope_id.replace("é", "e\u0301")
    assert standard.prepared.pae == (
        b"DSSEv1 "
        + str(len(claim.payload_type.encode("utf-8"))).encode("ascii")
        + b" "
        + claim.payload_type.encode("utf-8")
        + b" 3806 "
        + standard.prepared.payload
    )
    assert standard.authorization_effect == urlsafe.authorization_effect == "none"
    for transport, measured in (("standard", standard), ("urlsafe", urlsafe)):
        serialized = trust.serialize_detached_envelope(
            claim,
            measured.detached_signatures,
            transport=transport,  # type: ignore[arg-type]
        )
        assert serialized == measured


def test_raw_whitespace_is_separate_from_envelope_projection() -> None:
    baseline = read()
    another = (json.dumps(json.loads(original()), indent=2, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    assert another != baseline.original_bytes
    with pytest.raises(ValueError, match="raw bytes differ"):
        trust.inspect_runtime_signature(
            another,
            expected_original_sha256=baseline.original_sha256,
            expected_envelope_digest=baseline.envelope_digest,
        )
    alternate = trust.inspect_runtime_signature(
        another,
        expected_original_sha256=digest(another),
        expected_envelope_digest=baseline.envelope_digest,
    )
    assert alternate.prepared == baseline.prepared
    assert alternate.canonical_envelope_bytes == baseline.canonical_envelope_bytes
    assert alternate.original_sha256 != baseline.original_sha256
    with pytest.raises(ValueError, match="expected projection digest"):
        trust.inspect_runtime_signature(
            baseline.original_bytes,
            expected_original_sha256=baseline.original_sha256,
            expected_envelope_digest=_ORIGINALS["urlsafe"][1],
        )


def test_native_public_verification_both_transports(
    native_verifier: trust.PublicSignatureVerifier,
) -> None:
    for transport in ("standard", "urlsafe"):
        measured = read(transport)
        verification = check(measured, native_verifier)
        assert verification.readback == measured
        assert verification.checked_public_key_digests == tuple(
            (key.key_id, digest(key.public_key_bytes)) for key in _KEYS
        )
        assert verification.verification_effect == "supplied_key_math_only"
        assert not verification.authority_established and not verification.independence_established
        assert verification.authorization_effect == "none"
        for key, signature in zip(_KEYS, measured.detached_signatures, strict=True):
            with pytest.raises(ValueError, match="mathematical check"):
                native_verifier(
                    key.public_key_bytes, measured.prepared.pae + b" ", signature.signature
                )


def changed_claim(mutation: str) -> RuntimeSignedClaim:
    value = copy.deepcopy(read().prepared.claim.model_dump(mode="json"))
    if mutation == "domain":
        value["authority_domain"] = "observation"
        value["signature_domain"] = (
            value["signature_domain"].removesuffix(":candidate") + ":observation"
        )
    elif mutation in {"scope", "unicode"}:
        change = (
            "another-scope" if mutation == "scope" else value["scope_id"].replace("é", "e\u0301")
        )
        assert change != value["scope_id"]
        value["scope_id"] = change
        for signer in value["signers"]:
            signer["scope_id"] = change
    elif mutation == "tenant":
        value["tenant_id"] = "different-tenant"
        for signer in value["signers"]:
            signer["tenant_id"] = "different-tenant"
    elif mutation == "time":
        value["time"]["trusted_decision_time"] = "2026-11-10T20:00:01Z"
    elif mutation == "replay":
        value["replay"]["sequence"] = 1
    else:
        raise AssertionError(mutation)
    return RuntimeSignedClaim.model_validate(value)


@pytest.mark.parametrize("mutation", ["domain", "scope", "unicode", "tenant", "time", "replay"])
def test_coherent_changed_claim_rejected_by_native_public_check(
    mutation: str, native_verifier: trust.PublicSignatureVerifier
) -> None:
    baseline = read()
    changed = trust.serialize_detached_envelope(
        changed_claim(mutation), baseline.detached_signatures, transport="standard"
    )
    # The changed synthetic transport is structurally valid; the original
    # public signatures cannot authenticate its different exact PAE bytes.
    assert changed.prepared.pae != baseline.prepared.pae
    assert changed.detached_signatures == baseline.detached_signatures
    with pytest.raises(ValueError, match="mathematical check"):
        check(changed, native_verifier)


def test_signature_substitution_and_roster_fail_closed(
    native_verifier: trust.PublicSignatureVerifier,
) -> None:
    baseline = read()
    first, second = baseline.detached_signatures
    swapped = trust.serialize_detached_envelope(
        baseline.prepared.claim,
        (
            trust.DetachedSignatureBytes(first.key_id, second.signature),
            trust.DetachedSignatureBytes(second.key_id, first.signature),
        ),
        transport="standard",
    )
    with pytest.raises(ValueError, match="mathematical check"):
        check(swapped, native_verifier)
    for roster in (_KEYS[:1], tuple(reversed(_KEYS))):
        with pytest.raises(ValueError, match="roster does not match"):
            trust.verify_runtime_signatures(
                baseline.original_bytes,
                expected_original_sha256=baseline.original_sha256,
                expected_envelope_digest=baseline.envelope_digest,
                supplied_keys=roster,
                verifier=native_verifier,
            )
    # Matching key-id text cannot smuggle in different supplied public bytes.
    with pytest.raises(ValueError, match="mathematical check"):
        trust.verify_runtime_signatures(
            baseline.original_bytes,
            expected_original_sha256=baseline.original_sha256,
            expected_envelope_digest=baseline.envelope_digest,
            supplied_keys=(
                trust.SuppliedPublicKey(_KEYS[0].key_id, _KEYS[1].public_key_bytes),
                _KEYS[1],
            ),
            verifier=native_verifier,
        )
    with pytest.raises(ValueError, match="never return a success flag"):
        check(baseline, lambda _key, _pae, _sig: True)  # type: ignore[arg-type,return-value]


def _structural_original(wire: dict[str, Any]) -> tuple[bytes, str]:
    # Test-only independent digest projection. Deliberately do not call the
    # D projection API, which would reject invalid shape before the readback test.
    projection = {name: value for name, value in wire.items() if name != "self_digest"}
    projection_digest = digest(
        b"agent-assure:signature-envelope/v1\x00" + canonical_bytes(projection)
    )
    wire["self_digest"] = projection_digest
    return canonical_bytes(wire), projection_digest


@pytest.mark.parametrize(
    "mutation",
    [
        "hint",
        "payload-digest",
        "stale-claim",
        "payload-type",
        "padding",
        "pad-bits",
        "mixed-alphabet",
        "indented",
    ],
)
def test_malformed_dsse_wire_cannot_be_inspected(mutation: str) -> None:
    value = json.loads(original())
    dsse = value["dsse"]
    if mutation == "hint":
        dsse["signatures"][0]["keyid"] = "different-key"
    elif mutation == "payload-digest":
        value["payload_digest"] = "sha256:" + "0" * 64
    elif mutation == "stale-claim":
        value["claim"]["environment_id"] = "stale-claim"
    elif mutation == "payload-type":
        dsse["payloadType"] = "application/vnd.incorrect"
    elif mutation == "padding":
        dsse["signatures"][0]["sig"] = dsse["signatures"][0]["sig"].rstrip("=")
    elif mutation == "pad-bits":
        sig = dsse["signatures"][0]["sig"]
        assert sig.endswith("==")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        last = alphabet.index(sig[-3])
        assert last % 16 == 0
        dsse["signatures"][0]["sig"] = sig[:-3] + alphabet[last + 1] + "=="
    elif mutation == "mixed-alphabet":
        sig = dsse["signatures"][0]["sig"]
        assert "+" in sig and "/" in sig
        dsse["signatures"][0]["sig"] = sig.replace("+", "-", 1)
    elif mutation == "indented":
        noncanonical = json.dumps(value["claim"], indent=2, ensure_ascii=False).encode("utf-8")
        dsse["payload"] = base64.b64encode(noncanonical).decode("ascii")
        value["payload_digest"] = digest(noncanonical)
    raw, projection = _structural_original(value)
    with pytest.raises(ValueError):
        trust.inspect_runtime_signature(
            raw, expected_original_sha256=digest(raw), expected_envelope_digest=projection
        )


def test_dsse_pae_utf8_and_strict_arguments() -> None:
    assert trust.dsse_pae("é", "π🌱".encode()) == b"DSSEv1 2 \xc3\xa9 6 \xcf\x80\xf0\x9f\x8c\xb1"
    for kind in ("", "\ud800", "x" * 513):
        with pytest.raises(ValueError):
            trust.dsse_pae(kind, b"claim")
    for payload in (b"", b"x" * (trust.MAX_RUNTIME_SIGNED_CLAIM_BYTES + 1), bytearray(b"x")):
        with pytest.raises(ValueError, match="payload bytes"):
            trust.dsse_pae("application/json", payload)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="typed runtime claim"):
        trust.prepare_runtime_claim({})  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="64 detached"):
        trust.DetachedSignatureBytes("k", b"x" * 63)
    with pytest.raises(ValueError, match="32 public"):
        trust.SuppliedPublicKey("k", b"x" * 31)


def test_serialization_and_public_roster_bounds() -> None:
    measured = read()
    with pytest.raises(ValueError, match="standard or URL-safe"):
        trust.serialize_detached_envelope(
            measured.prepared.claim,
            measured.detached_signatures,
            transport="mixed",  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="bounded exact detached"):
        trust.serialize_detached_envelope(measured.prepared.claim, (), transport="standard")
    with pytest.raises(ValueError, match="exact detached signature byte rows"):
        trust.serialize_detached_envelope(
            measured.prepared.claim,
            ({},),
            transport="standard",  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="roster differs"):
        trust.serialize_detached_envelope(
            measured.prepared.claim,
            tuple(reversed(measured.detached_signatures)),
            transport="standard",
        )
    for roster in ((), tuple(_KEYS[0] for _ in range(trust.MAX_RUNTIME_SIGNATURES + 1))):
        with pytest.raises(ValueError, match="bounded exact supplied"):
            trust.verify_runtime_signatures(
                measured.original_bytes,
                expected_original_sha256=measured.original_sha256,
                expected_envelope_digest=measured.envelope_digest,
                supplied_keys=roster,
                verifier=lambda _key, _pae, _sig: None,
            )
    with pytest.raises(ValueError, match="caller-owned verifier"):
        trust.verify_runtime_signatures(
            measured.original_bytes,
            expected_original_sha256=measured.original_sha256,
            expected_envelope_digest=measured.envelope_digest,
            supplied_keys=_KEYS,
            verifier=False,  # type: ignore[arg-type]
        )


def declared(**changes: Any) -> trust.DeclaredProvenanceContext:
    return trust.DeclaredProvenanceContext(
        **(
            {
                "origin": StructuredFieldOrigin.model_self_report,
                "claim_scope_id": "observed_approval",
                "tenant_id": "tenant",
                "run_id": "A",
            }
            | changes
        )
    )


def expected(**changes: Any) -> trust.ExpectedProvenanceContext:
    return trust.ExpectedProvenanceContext(
        **(
            {
                "claim_scope_id": "observed_approval",
                "tenant_id": "tenant",
                "run_id": "A",
            }
            | changes
        )
    )


def test_retained_trust_seeds_are_nonauthorizing(
    native_verifier: trust.PublicSignatureVerifier,
) -> None:
    data = fixture()
    cases = {row["id"]: row for row in data["seed_cases"]}
    assert set(cases) == {f"TRUST-{i:03d}" for i in range(1, 7)}
    scopes = tuple(data["claimed_scope_roster"])
    verified = check(read(), native_verifier)
    seed_1 = cases["TRUST-001"]["input"]
    assert seed_1["signature_verified"] is True  # retained seed: no bool passed as authority
    one = trust.inspect_observation_provenance(
        declared(origin=StructuredFieldOrigin(seed_1["origin"])),
        expected(),
        supplied_closed_claim_scopes=scopes,
        signature_observation=verified,
    )
    two = trust.inspect_observation_provenance(
        declared(service_name=cases["TRUST-002"]["input"]["service.name"]),
        expected(),
        supplied_closed_claim_scopes=scopes,
    )
    three_input = cases["TRUST-003"]["input"]
    three = trust.inspect_observation_provenance(
        declared(claim_scope_id=three_input["approved_scope"]),
        expected(claim_scope_id=three_input["requested_scope"]),
        supplied_closed_claim_scopes=scopes,
    )
    four = trust.inspect_observation_provenance(
        declared(claim_scope_id=cases["TRUST-004"]["input"]["scope"]),
        expected(),
        supplied_closed_claim_scopes=scopes,
    )
    five_input = cases["TRUST-005"]["input"]
    five = trust.inspect_observation_provenance(
        declared(run_id=five_input["signed_run"]),
        expected(run_id=five_input["evaluated_run"]),
        supplied_closed_claim_scopes=scopes,
    )
    seed_6 = cases["TRUST-006"]["input"]
    assert seed_6 == {"payload_digest_matches": True, "upstream_instrumentation_qualified": False}
    six = trust.inspect_observation_provenance(
        declared(tenant_id=verified.readback.prepared.claim.tenant_id),
        expected(tenant_id=verified.readback.prepared.claim.tenant_id),
        supplied_closed_claim_scopes=scopes,
        signature_observation=verified,
    )
    observed = {
        "TRUST-001": {
            "independent_approval_eligible": one.independent_approval_eligible,
            "origin": one.origin.value,
        },
        "TRUST-002": {"independent_approval_eligible": two.independent_approval_eligible},
        "TRUST-003": {"eligible": three.eligible},
        "TRUST-004": {"execution_status": four.execution_status},
        "TRUST-005": {"eligible": five.eligible},
        "TRUST-006": {"independence_established": six.independence_established},
    }
    assert observed == {case_id: row["expected"] for case_id, row in cases.items()}
    assert [v.disposition for v in (one, two, three, four, five, six)] == [
        "inspection_only",
        "inspection_only",
        "context_mismatch",
        "unknown_scope",
        "context_mismatch",
        "inspection_only",
    ]
    assert one.detached_signature_observation == verified
    assert one.signature_claim_tenant_matches_declaration is False
    assert two.signature_claim_tenant_matches_declaration is None
    assert six.signature_claim_tenant_matches_declaration is True
    assert not one.signed_subject_binding_established
    assert not six.signed_subject_binding_established
    with pytest.raises((TypeError, ValueError), match="field eligible is declared with init=False"):
        replace(six, eligible=True)  # type: ignore[arg-type]
    with pytest.raises(
        (TypeError, ValueError), match="field authority_established is declared with init=False"
    ):
        replace(verified, authority_established=True)  # type: ignore[arg-type]
    assert two.declared.service_name == "independent-observer"
    assert all(v.authorization_effect == "none" for v in (one, two, three, four, five, six))


def test_provenance_context_and_scope_roster_are_exact() -> None:
    scopes = ("observed_approval", "observed_execution")
    for origin in StructuredFieldOrigin:
        measured = trust.inspect_observation_provenance(
            declared(origin=origin),
            expected(tenant_id="different"),
            supplied_closed_claim_scopes=scopes,
        )
        assert measured.origin is origin and not measured.declared_context_matches
        assert measured.disposition == "context_mismatch" and not measured.eligible
    unknown = trust.inspect_observation_provenance(
        declared(), expected(claim_scope_id="unlisted"), supplied_closed_claim_scopes=scopes
    )
    assert unknown.execution_status == "invalid"
    assert unknown.supplied_scope_roster_digest == digest(canonical_bytes(list(scopes)))
    with pytest.raises(ValueError, match="existing exact StructuredFieldOrigin"):
        declared(origin="independent_observer")
    for roster in ((), tuple(reversed(scopes)), (scopes[0], scopes[0]), ("",)):
        with pytest.raises(ValueError):
            trust.inspect_observation_provenance(
                declared(), expected(), supplied_closed_claim_scopes=roster
            )
    with pytest.raises(ValueError, match="explicit typed readback"):
        trust.inspect_observation_provenance(
            declared(),
            expected(),
            supplied_closed_claim_scopes=scopes,
            signature_observation=True,  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="exact declared"):
        trust.inspect_observation_provenance({}, expected(), supplied_closed_claim_scopes=scopes)  # type: ignore[arg-type]
