from __future__ import annotations

import _ssl
import ctypes
import hashlib
import json
import os
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any, Literal

import pytest

from agent_assure.canonical.v1 import source_event_identity_projection_bytes
from agent_assure.policies import v1_trust_eligibility as eligibility
from agent_assure.release_trust import v1_serialization as serialization
from agent_assure.schema.common import ReasonCode
from agent_assure.schema.v1_identity import (
    RUNTIME_SIGNATURE_SUBJECT_PROFILES,
    RuntimeReplayContext,
    RuntimeSignedClaim,
    RuntimeSignerContext,
    RuntimeTimeContext,
    SourceEventIdentity,
)

ROOT = Path(__file__).resolve().parents[3]
CASES = json.loads((ROOT / "tests/fixtures/v1/trust-02/temporal-cases.json").read_bytes())
SCHEMA = ROOT / "schemas/v1.0.0rc1/source-event-identity.schema.json"
NOW = "2026-11-10T20:00:00Z"
ZERO = "sha256:" + "0" * 64
POLICY = "sha256:" + "1" * 64
SCOPE = "sha256:" + "2" * 64
RECEIPT = "sha256:" + "3" * 64
TRUST = "sha256:" + "4" * 64
STATUS = "sha256:" + "5" * 64
# The seed and public keys are published test-vector material.
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
OTHER_SEED = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
OTHER_PUBLIC = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
PRIVATE_DER = bytes.fromhex("302e020100300506032b657004220420")
PUBLIC_DER = bytes.fromhex("302a300506032b6570032100")
Crypto = tuple[Callable[[bytes], bytes], serialization.PublicSignatureVerifier]


def digest(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _cli_crypto(tmp_path: Path, seed: bytes) -> Crypto:
    openssl = shutil.which("openssl")
    if openssl is None and os.name == "nt":
        location = Path("C:/Program Files/Git/usr/bin/openssl.exe")
        if location.is_file():
            openssl = str(location)
    if openssl is None:
        pytest.fail("OpenSSL is required for the synthetic Ed25519 fixture")

    private = tmp_path / "synthetic-private.der"
    public = tmp_path / "public.der"
    frame = tmp_path / "frame.bin"
    detached = tmp_path / "signature.bin"
    private.write_bytes(PRIVATE_DER + seed)

    def sign(pae: bytes) -> bytes:
        frame.write_bytes(pae)
        subprocess.run(
            [
                openssl,
                "pkeyutl",
                "-sign",
                "-keyform",
                "DER",
                "-inkey",
                str(private),
                "-rawin",
                "-in",
                str(frame),
                "-out",
                str(detached),
            ],
            check=True,
            capture_output=True,
            timeout=15,
        )
        return detached.read_bytes()

    def verify(public_key: bytes, pae: bytes, signature: bytes, /) -> None:
        public.write_bytes(PUBLIC_DER + public_key)
        frame.write_bytes(pae)
        detached.write_bytes(signature)
        result = subprocess.run(
            [
                openssl,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(public),
                "-rawin",
                "-in",
                str(frame),
                "-sigfile",
                str(detached),
            ],
            check=False,
            capture_output=True,
            timeout=15,
        )
        if result.returncode:
            # The CLI status alone does not distinguish rejection from backend failure.
            raise ValueError("synthetic signature check failed")

    return sign, verify


@pytest.fixture
def crypto(tmp_path: Path) -> Crypto:
    return _cli_crypto(tmp_path, SEED)


@pytest.fixture
def other_crypto(tmp_path: Path) -> Crypto:
    other = tmp_path / "other-synthetic-signer"
    other.mkdir()
    return _cli_crypto(other, OTHER_SEED)


def test_builtin_ssl_uses_explicit_native_library(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    library = tmp_path / "selected-libcrypto"
    library.touch()
    monkeypatch.setenv("AGENT_ASSURE_TEST_LIBCRYPTO", str(library))

    assert _native_library_path(None) == library.resolve(strict=True)


@pytest.mark.parametrize("selection", [None, "relative", "missing", "directory"])
def test_builtin_ssl_requires_an_explicit_absolute_library_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, selection: str | None
) -> None:
    if selection is None:
        monkeypatch.delenv("AGENT_ASSURE_TEST_LIBCRYPTO", raising=False)
    else:
        location = {
            "relative": Path("libcrypto.so"),
            "missing": tmp_path / "missing",
            "directory": tmp_path,
        }[selection]
        monkeypatch.setenv("AGENT_ASSURE_TEST_LIBCRYPTO", str(location))

    with pytest.raises(pytest.fail.Exception, match="AGENT_ASSURE_TEST_LIBCRYPTO"):
        _native_library_path(None)


def _native_library_path(ssl_origin: str | None) -> Path:
    if ssl_origin is None:
        # A built-in _ssl has no module handle for resolving libcrypto symbols.
        location = os.environ.get("AGENT_ASSURE_TEST_LIBCRYPTO")
        if not location:
            pytest.fail("built-in _ssl requires AGENT_ASSURE_TEST_LIBCRYPTO")
        library = Path(location)
        if not library.is_absolute() or not library.is_file():
            pytest.fail("AGENT_ASSURE_TEST_LIBCRYPTO must name a trusted absolute libcrypto file")
        return library.resolve(strict=True)

    ssl_module = Path(ssl_origin).resolve(strict=True)
    if os.name == "nt":
        # Windows does not resolve exports through dependency modules.
        libraries = list(ssl_module.parent.glob("libcrypto-*.dll"))
        if len(libraries) != 1:
            pytest.fail("expected one OpenSSL crypto DLL next to CPython's _ssl module")
        return libraries[0]
    return ssl_module


@pytest.fixture(scope="module")
def native_verifier() -> serialization.PublicSignatureVerifier:
    """Use an explicitly identified OpenSSL backend for the structured EVP result."""
    lib = ctypes.CDLL(str(_native_library_path(getattr(_ssl, "__file__", None))))

    pointer = ctypes.c_void_p
    buffer = ctypes.c_char_p
    size = ctypes.c_size_t
    lib.OBJ_txt2nid.argtypes = [buffer]
    lib.OBJ_txt2nid.restype = ctypes.c_int
    lib.EVP_PKEY_new_raw_public_key.argtypes = [ctypes.c_int, pointer, buffer, size]
    lib.EVP_PKEY_new_raw_public_key.restype = pointer
    lib.EVP_PKEY_free.argtypes = [pointer]
    lib.EVP_PKEY_free.restype = None
    lib.EVP_MD_CTX_new.argtypes = []
    lib.EVP_MD_CTX_new.restype = pointer
    lib.EVP_MD_CTX_free.argtypes = [pointer]
    lib.EVP_MD_CTX_free.restype = None
    lib.EVP_DigestVerifyInit.argtypes = [pointer, pointer, pointer, pointer, pointer]
    lib.EVP_DigestVerifyInit.restype = ctypes.c_int
    lib.EVP_DigestVerify.argtypes = [pointer, buffer, size, buffer, size]
    lib.EVP_DigestVerify.restype = ctypes.c_int
    lib.ERR_clear_error.argtypes = []
    lib.ERR_clear_error.restype = None
    ed25519 = lib.OBJ_txt2nid(b"ED25519")
    if not ed25519:
        pytest.fail("CPython's OpenSSL lacks Ed25519")

    def verify(public_key: bytes, pae: bytes, signature: bytes, /) -> None:
        lib.ERR_clear_error()
        key = context = None
        try:
            key = lib.EVP_PKEY_new_raw_public_key(ed25519, None, public_key, len(public_key))
            if not key:
                raise RuntimeError("OpenSSL could not load the synthetic verifier key")
            context = lib.EVP_MD_CTX_new()
            if not context or lib.EVP_DigestVerifyInit(context, None, None, None, key) != 1:
                raise RuntimeError("OpenSSL could not initialize the synthetic verifier")
            result = lib.EVP_DigestVerify(context, signature, len(signature), pae, len(pae))
            if result == 0:
                raise eligibility.SignatureRejected("OpenSSL rejected the synthetic signature")
            if result != 1:
                raise RuntimeError("OpenSSL could not complete synthetic verification")
        finally:
            lib.EVP_MD_CTX_free(context)
            lib.EVP_PKEY_free(key)
            lib.ERR_clear_error()

    return verify


def trusted_context(
    instant: str = NOW,
    *,
    revocation_state: Any = "not_revoked",
    effective_at: str | None = None,
) -> eligibility.SyntheticTrustContext:
    signer = RuntimeSignerContext(
        signer_id="fixture-reviewer",
        issuer_id="fixture-issuer",
        key_id="fixture-key",
        key_snapshot_digest=digest(PUBLIC),
        trust_snapshot_digest=TRUST,
        authority_policy_digest=POLICY,
        role="fixture-independent-observer",
        scope_id="observed_execution",
        scope_digest=SCOPE,
        tenant_id="synthetic-tenant",
        key_valid_from=CASES["key_valid_from"],
        key_valid_until=CASES["key_valid_until"],
        revocation_state=revocation_state,
        revocation_evidence_digest=STATUS,
        revocation_evaluated_at=instant,
        revocation_effective_at=effective_at,
    )
    identity = SourceEventIdentity(
        identity_contract_id="source-event-identity/v1",
        run_id="fixture-run",
        producer_id="fixture-instrumentation",
        producer_epoch="epoch-1",
        event_id="fixture-event",
    )
    return eligibility.SyntheticTrustContext(
        authority_domain="observation",
        scope_id="observed_execution",
        scope_digest=SCOPE,
        tenant_id="synthetic-tenant",
        run_id="fixture-run",
        environment_id="synthetic-environment",
        signature_policy_digest=POLICY,
        candidate_applicability_policy_digest=ZERO,
        replay=RuntimeReplayContext(
            replay_domain="fixture-observation",
            replay_policy_digest=POLICY,
            applicability="not_applicable",
            sequence=None,
            nonce=None,
            nonapplicability_evidence_digest=ZERO,
        ),
        time=RuntimeTimeContext(
            trusted_decision_time=instant,
            trusted_time_receipt_digest=RECEIPT,
            event_time_requirement="not_applicable",
            authenticated_event_time=None,
            event_time_evidence_digest=None,
            event_time_policy_digest=POLICY,
            event_time_nonapplicability_evidence_digest=ZERO,
        ),
        signers=(
            eligibility.SyntheticTrustedSigner(
                signer,
                serialization.SuppliedPublicKey("fixture-key", PUBLIC),
                principal_digest=digest(b"fixture-reviewer-principal"),
            ),
        ),
        subject=eligibility.SyntheticEvidenceSubject(
            identity,
            digest(SCHEMA.read_bytes()),
            "independent_observation",
            principal_digest=digest(b"fixture-instrumentation-principal"),
        ),
    )


def signed_claim(
    context: eligibility.SyntheticTrustContext,
    *,
    signer_changes: dict[str, object] | None = None,
    **claim_changes: object,
) -> RuntimeSignedClaim:
    subject = context.subject.identity
    domain, payload, projection = RUNTIME_SIGNATURE_SUBJECT_PROFILES[subject.identity_contract_id]
    authority = claim_changes.get("authority_domain", context.authority_domain)
    subject_digest = digest(source_event_identity_projection_bytes(subject.model_dump(mode="json")))
    signer = context.signers[0].context.model_dump(mode="json")
    signer.update(signer_changes or {})
    value = {
        "claim_format": "agent-assure-runtime-signed-claim/v1",
        "signature_profile": "signature-envelope/v1",
        "algorithm": "Ed25519",
        "authority_domain": authority,
        "subject_contract_id": subject.identity_contract_id,
        "subject_digest": subject_digest,
        "subject_schema_digest": context.subject.schema_digest,
        "subject_projection_id": projection,
        "subject_projection_digest": subject_digest,
        "signature_domain": f"{domain}:{authority}",
        "payload_type": payload,
        "signature_policy_digest": context.signature_policy_digest,
        "scope_id": context.scope_id,
        "scope_digest": context.scope_digest,
        "tenant_id": context.tenant_id,
        "candidate_digest": None,
        "candidate_applicability_policy_digest": context.candidate_applicability_policy_digest,
        "environment_id": context.environment_id,
        "replay": context.replay,
        "time": context.time,
        "signers": (signer, *(row.context for row in context.signers[1:])),
    }
    value.update(claim_changes)
    return RuntimeSignedClaim.model_validate(value)


def signed_envelope(
    claim: RuntimeSignedClaim,
    sign: Callable[[bytes], bytes],
    *,
    cosign: tuple[Callable[[bytes], bytes], ...] = (),
) -> eligibility.SignedSyntheticEvidence:
    frame = serialization.prepare_runtime_claim(claim).pae
    measured = serialization.serialize_detached_envelope(
        claim,
        tuple(
            serialization.DetachedSignatureBytes(row.key_id, signer(frame))
            for row, signer in zip(claim.signers, (sign, *cosign), strict=True)
        ),
        transport="standard",
    )
    return eligibility.SignedSyntheticEvidence(
        measured.original_bytes, measured.original_sha256, measured.envelope_digest
    )


def evaluate(
    context: eligibility.SyntheticTrustContext,
    claim: RuntimeSignedClaim,
    crypto: Crypto,
) -> eligibility.SyntheticEligibility:
    sign, verify = crypto
    return eligibility.assess_synthetic_eligibility(
        signed_envelope(claim, sign), context=context, verifier=verify
    )


@pytest.mark.parametrize("case", CASES["cases"], ids=lambda case: case["id"])
def test_key_validity_and_revocation(case: dict[str, Any], crypto: Crypto) -> None:
    context = trusted_context(
        case["time"], revocation_state=case["state"], effective_at=case["effective_at"]
    )
    result = evaluate(context, signed_claim(context), crypto)
    assert result.reason == case["expected"]
    assert result.outcome == (
        "eligible_evidence_present" if case["expected"] == "eligible" else "inconclusive"
    )
    assert result.authorization_effect == "none"


@pytest.mark.parametrize(
    "changes",
    [
        {"signer_id": "different-reviewer"},
        {"issuer_id": "different-issuer"},
        {"role": "fixture-independent-observer-copy"},
        {"key_id": "unrecognized-key"},
        {"trust_snapshot_digest": ZERO},
        {"authority_policy_digest": ZERO},
        {"revocation_state": "unresolved"},
    ],
)
def test_valid_signature_with_untrusted_signer_context(
    changes: dict[str, object],
    crypto: Crypto,
) -> None:
    context = trusted_context()
    result = evaluate(context, signed_claim(context, signer_changes=changes), crypto)
    assert (result.reason, result.outcome) == ("signer_mismatch", "inconclusive")


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"authority_domain": "approval"}, "scope_mismatch"),
        ({"scope_id": "producer_invented_permission"}, "scope_mismatch"),
        ({"scope_id": "observed_approval"}, "scope_mismatch"),
        ({"scope_digest": ZERO}, "scope_mismatch"),
        ({"tenant_id": "other-tenant"}, "scope_mismatch"),
        ({"environment_id": "other-environment"}, "scope_mismatch"),
        ({"signature_policy_digest": ZERO}, "scope_mismatch"),
        ({"subject_digest": ZERO}, "subject_mismatch"),
        ({"subject_schema_digest": ZERO}, "subject_mismatch"),
        ({"subject_projection_digest": ZERO}, "subject_mismatch"),
    ],
)
def test_valid_signature_with_untrusted_claim_scope_or_subject(
    changes: dict[str, object],
    reason: str,
    crypto: Crypto,
) -> None:
    context = trusted_context()
    signer = {
        field: changes[field]
        for field in ("scope_id", "scope_digest", "tenant_id")
        if field in changes
    }
    result = evaluate(context, signed_claim(context, signer_changes=signer, **changes), crypto)
    assert (result.reason, result.outcome) == (reason, "inconclusive")


def test_event_identity_from_another_run_is_inconclusive(crypto: Crypto) -> None:
    context = trusted_context()
    different_run = replace(
        context,
        subject=replace(
            context.subject,
            identity=context.subject.identity.model_copy(update={"run_id": "different-run"}),
        ),
    )
    result = evaluate(context, signed_claim(different_run), crypto)
    assert (result.reason, result.outcome) == ("subject_mismatch", "inconclusive")
    result = evaluate(different_run, signed_claim(different_run), crypto)
    assert (result.reason, result.outcome) == ("subject_mismatch", "inconclusive")


def test_trusted_time_and_revocation_snapshot_must_be_current(crypto: Crypto) -> None:
    context = trusted_context()
    older = "2026-11-10T19:59:59Z"
    for signed in (
        signed_claim(trusted_context(older)),
        signed_claim(
            context, time=context.time.model_copy(update={"trusted_time_receipt_digest": ZERO})
        ),
    ):
        result = evaluate(context, signed, crypto)
        assert (result.reason, result.outcome) == ("time_mismatch", "inconclusive")
    remembered = context.signers[0]
    stale = replace(
        remembered, context=remembered.context.model_copy(update={"revocation_evaluated_at": older})
    )
    stale_context = replace(context, signers=(stale,))
    result = evaluate(stale_context, signed_claim(stale_context), crypto)
    assert (result.reason, result.outcome) == ("revocation_stale", "inconclusive")


def test_public_key_substitution_and_verifier_diagnostics(
    crypto: Crypto, native_verifier: serialization.PublicSignatureVerifier
) -> None:
    context = trusted_context()
    sign, verify = crypto
    original = signed_envelope(signed_claim(context), sign)
    signer = context.signers[0]
    other = replace(signer, key=replace(signer.key, public_key_bytes=OTHER_PUBLIC))
    mismatch = replace(context, signers=(other,))
    result = eligibility.assess_synthetic_eligibility(original, context=mismatch, verifier=verify)
    assert (result.reason, result.outcome) == ("signer_mismatch", "inconclusive")
    other = replace(
        other,
        context=other.context.model_copy(update={"key_snapshot_digest": digest(OTHER_PUBLIC)}),
    )
    mismatch = replace(context, signers=(other,))
    result = evaluate(mismatch, signed_claim(mismatch), crypto)
    assert (result.reason, result.outcome, result.authorization_effect) == (
        "verifier_error",
        "inconclusive",
        "none",
    )
    result = evaluate(mismatch, signed_claim(mismatch), (sign, native_verifier))
    assert (result.reason, result.outcome, result.authorization_effect) == (
        "invalid_signature",
        "inconclusive",
        "none",
    )
    result = eligibility.assess_synthetic_eligibility(
        original, context=context, verifier=native_verifier
    )
    assert (result.reason, result.outcome, result.authorization_effect) == (
        "eligible",
        "eligible_evidence_present",
        "none",
    )


def test_native_verifier_setup_failure_stays_inconclusive(
    crypto: Crypto, native_verifier: serialization.PublicSignatureVerifier
) -> None:
    sign, _ = crypto
    context = trusted_context()

    def unavailable_key(_public_key: bytes, pae: bytes, signature: bytes, /) -> None:
        native_verifier(b"", pae, signature)

    result = evaluate(context, signed_claim(context), (sign, unavailable_key))
    assert (result.reason, result.outcome, result.authorization_effect) == (
        "verifier_error",
        "inconclusive",
        "none",
    )


def test_definitive_signature_rejection_stays_inconclusive(crypto: Crypto) -> None:
    sign, _ = crypto
    context = trusted_context()
    rejection = eligibility.SignatureRejected("cryptographic verification rejected the signature")

    def verifier_rejects(*_inputs: bytes) -> None:
        raise rejection

    result = eligibility.assess_synthetic_eligibility(
        signed_envelope(signed_claim(context), sign),
        context=context,
        verifier=verifier_rejects,
    )

    assert (result.reason, result.outcome, result.authorization_effect) == (
        "invalid_signature",
        "inconclusive",
        "none",
    )


@pytest.mark.parametrize("failure", [ValueError, RuntimeError, OSError, TimeoutError])
def test_verifier_exception_leaves_fixture_inconclusive(
    crypto: Crypto, failure: type[Exception]
) -> None:
    sign, _ = crypto
    context = trusted_context()

    def verifier_unavailable(*_inputs: bytes) -> None:
        raise failure("verifier could not establish a result")

    result = eligibility.assess_synthetic_eligibility(
        signed_envelope(signed_claim(context), sign),
        context=context,
        verifier=verifier_unavailable,
    )

    assert (result.reason, result.outcome, result.authorization_effect) == (
        "verifier_error",
        "inconclusive",
        "none",
    )


def test_envelope_pins_and_no_evidence(crypto: Crypto) -> None:
    context = trusted_context()
    sign, verify = crypto
    envelope = signed_envelope(signed_claim(context), sign)
    for candidate, expected in (
        (None, "missing_evidence"),
        (replace(envelope, original_sha256=ZERO), "invalid_envelope"),
        (replace(envelope, envelope_digest=ZERO), "invalid_envelope"),
    ):
        result = eligibility.assess_synthetic_eligibility(
            candidate, context=context, verifier=verify
        )
        assert (result.reason, result.outcome) == (expected, "inconclusive")


@pytest.mark.parametrize("authority_domain", ["observation", "approval"])
def test_validly_signed_llm_judgment_stays_advisory(authority_domain: Any, crypto: Crypto) -> None:
    context = trusted_context()
    if authority_domain == "approval":
        signer = context.signers[0]
        reviewer = replace(
            signer,
            context=signer.context.model_copy(
                update={"scope_id": "observed_approval", "role": "fixture-human-approver"}
            ),
        )
        context = replace(
            context,
            authority_domain=authority_domain,
            scope_id="observed_approval",
            signers=(reviewer,),
        )
    sign, verify = crypto
    model_event = context.subject.identity.model_copy(update={"event_id": "llm-event"})
    advisory_subject = replace(context.subject, identity=model_event, kind="llm_judgment")
    advisory_context = replace(context, subject=advisory_subject)
    claim = signed_claim(advisory_context)
    envelope = signed_envelope(claim, sign)
    proof = serialization.verify_runtime_signatures(
        envelope.original_bytes,
        expected_original_sha256=envelope.original_sha256,
        expected_envelope_digest=envelope.envelope_digest,
        supplied_keys=(advisory_context.signers[0].key,),
        verifier=verify,
    )
    assert proof.readback.prepared.claim == claim
    result = eligibility.assess_synthetic_eligibility(
        envelope, context=advisory_context, verifier=verify
    )
    assert result.reason == ReasonCode.LLM_JUDGE_VERDICT_BEARING_NOT_SUPPORTED
    assert result.advisory
    assert result.outcome == "inconclusive"
    assert result.authorization_effect == "none"
    assert (
        eligibility.assess_synthetic_eligibility(envelope, context=context, verifier=verify).reason
        == "subject_mismatch"
    )


@pytest.mark.parametrize("kind", ["self_report", "unqualified"])
def test_signature_cannot_establish_independence(kind: Any, crypto: Crypto) -> None:
    context = trusted_context()
    context = replace(context, subject=replace(context.subject, kind=kind))
    result = evaluate(context, signed_claim(context), crypto)
    assert (result.reason, result.outcome, result.advisory) == (
        "independent_evidence_missing",
        "inconclusive",
        False,
    )


def test_missing_subject_lineage_is_inconclusive(crypto: Crypto) -> None:
    context = trusted_context()
    result = evaluate(replace(context, subject=None), signed_claim(context), crypto)
    assert (result.reason, result.outcome) == ("independent_evidence_missing", "inconclusive")


def test_subject_producer_cannot_attest_as_independent(crypto: Crypto) -> None:
    context = trusted_context()
    context = replace(
        context,
        subject=replace(
            context.subject,
            identity=context.subject.identity.model_copy(
                update={"producer_id": context.signers[0].context.signer_id}
            ),
        ),
    )
    result = evaluate(context, signed_claim(context), crypto)
    assert (result.reason, result.outcome) == ("independent_evidence_missing", "inconclusive")


@pytest.mark.parametrize("alias", ["Fixture-Instrumentation", "fixture-instrumentation "])
def test_trusted_principal_binding_prevents_identity_alias_from_claiming_independence(
    alias: str, crypto: Crypto
) -> None:
    context = trusted_context()
    assert context.subject is not None
    signer = context.signers[0]
    reviewer = replace(
        signer,
        context=signer.context.model_copy(update={"signer_id": alias}),
        principal_digest=context.subject.principal_digest,
    )
    selected = replace(context, signers=(reviewer,))
    result = evaluate(selected, signed_claim(selected), crypto)
    assert result.reason == "independent_evidence_missing"
    assert result.outcome == "inconclusive"


@pytest.mark.parametrize("principal", [None, "display-name", []])
@pytest.mark.parametrize("missing_from", ["signer", "producer"])
def test_independence_requires_authenticated_principals(
    principal: Any, missing_from: str, crypto: Crypto
) -> None:
    context = trusted_context()
    assert context.subject is not None
    claim = signed_claim(context)
    if missing_from == "signer":
        context = replace(
            context, signers=(replace(context.signers[0], principal_digest=principal),)
        )
    else:
        context = replace(context, subject=replace(context.subject, principal_digest=principal))
    result = evaluate(context, claim, crypto)
    assert result.reason == "independent_evidence_missing"
    assert result.outcome == "inconclusive"


@pytest.mark.parametrize("scope_id", ["unrecognized_scope", "observed_approval"])
def test_exact_scope_must_also_be_selected_for_the_fixture_authority(
    scope_id: str, crypto: Crypto
) -> None:
    context = trusted_context()
    signer = context.signers[0]
    selected = replace(
        context,
        scope_id=scope_id,
        signers=(
            replace(signer, context=signer.context.model_copy(update={"scope_id": scope_id})),
        ),
    )
    result = evaluate(selected, signed_claim(selected), crypto)
    assert (result.reason, result.outcome) == ("scope_mismatch", "inconclusive")


@pytest.mark.parametrize(
    ("authority", "scope", "role", "expected"),
    [
        ("observation", "observed_execution", "fixture-independent-observer", "eligible"),
        ("observation", "observed_execution", "fixture-human-approver", "signer_role_not_allowed"),
        ("approval", "observed_approval", "fixture-human-approver", "eligible"),
        (
            "approval",
            "observed_approval",
            "fixture-independent-observer",
            "signer_role_not_allowed",
        ),
        ("observation", "observed_execution", "fixture-unlisted", "signer_role_not_allowed"),
    ],
)
def test_fixture_scope_admits_only_its_selected_role(
    authority: Literal["observation", "approval"],
    scope: str,
    role: str,
    expected: str,
    crypto: Crypto,
) -> None:
    context = trusted_context()
    signer = context.signers[0]
    selected = replace(
        context,
        authority_domain=authority,
        scope_id=scope,
        signers=(
            replace(
                signer, context=signer.context.model_copy(update={"scope_id": scope, "role": role})
            ),
        ),
    )
    result = evaluate(selected, signed_claim(selected), crypto)
    assert result.reason == expected
    assert result.outcome == (
        "eligible_evidence_present" if expected == "eligible" else "inconclusive"
    )
    assert result.authorization_effect == "none"


@pytest.fixture
def two_signer_context() -> eligibility.SyntheticTrustContext:
    context = trusted_context()
    reviewer = context.signers[0]
    second = eligibility.SyntheticTrustedSigner(
        reviewer.context.model_copy(
            update={
                "signer_id": "second-reviewer",
                "key_id": "second-key",
                "key_snapshot_digest": digest(OTHER_PUBLIC),
            }
        ),
        serialization.SuppliedPublicKey("second-key", OTHER_PUBLIC),
        principal_digest=digest(b"second-reviewer-principal"),
    )
    return replace(context, signers=(reviewer, second))


def test_multisigner_requires_every_signature(
    two_signer_context: eligibility.SyntheticTrustContext,
    crypto: Crypto,
    other_crypto: Crypto,
    native_verifier: serialization.PublicSignatureVerifier,
) -> None:
    claim = signed_claim(two_signer_context)
    sign, _ = crypto
    cosign, _ = other_crypto
    envelope = signed_envelope(claim, sign, cosign=(cosign,))
    evaluate_envelope = eligibility.assess_synthetic_eligibility
    result = evaluate_envelope(envelope, context=two_signer_context, verifier=native_verifier)
    assert (result.reason, result.outcome) == ("eligible", "eligible_evidence_present")

    substituted = signed_envelope(claim, sign, cosign=(sign,))
    result = evaluate_envelope(substituted, context=two_signer_context, verifier=native_verifier)
    assert (result.reason, result.outcome, result.authorization_effect) == (
        "invalid_signature",
        "inconclusive",
        "none",
    )


def test_distinct_signer_ids_cannot_share_one_public_key(
    two_signer_context: eligibility.SyntheticTrustContext,
    crypto: Crypto,
) -> None:
    reviewer, second = two_signer_context.signers
    second = replace(
        second,
        context=second.context.model_copy(
            update={"key_snapshot_digest": reviewer.context.key_snapshot_digest}
        ),
        key=replace(second.key, public_key_bytes=reviewer.key.public_key_bytes),
    )
    selected = replace(two_signer_context, signers=(reviewer, second))
    sign, verify = crypto
    envelope = signed_envelope(signed_claim(selected), sign, cosign=(sign,))
    result = eligibility.assess_synthetic_eligibility(envelope, context=selected, verifier=verify)
    assert (result.reason, result.outcome, result.authorization_effect) == (
        "signer_key_reused",
        "inconclusive",
        "none",
    )


@pytest.mark.parametrize("alias_of", ["producer", "first-signer"])
def test_multisigner_evidence_requires_distinct_independent_principals(
    alias_of: str,
    two_signer_context: eligibility.SyntheticTrustContext,
    crypto: Crypto,
    other_crypto: Crypto,
) -> None:
    assert two_signer_context.subject is not None
    reviewer, second = two_signer_context.signers
    shared = (
        two_signer_context.subject.principal_digest
        if alias_of == "producer"
        else reviewer.principal_digest
    )
    selected = replace(
        two_signer_context, signers=(reviewer, replace(second, principal_digest=shared))
    )
    sign, verify = crypto
    cosign, _ = other_crypto
    envelope = signed_envelope(signed_claim(selected), sign, cosign=(cosign,))
    result = eligibility.assess_synthetic_eligibility(envelope, context=selected, verifier=verify)
    assert (result.reason, result.outcome, result.authorization_effect) == (
        "independent_evidence_missing",
        "inconclusive",
        "none",
    )


@pytest.mark.parametrize(
    ("context_changes", "expected"),
    [
        ({"key_valid_until": NOW}, "key_expired"),
        ({"revocation_state": "revoked", "revocation_effective_at": NOW}, "key_revoked"),
        ({"role": "fixture-human-approver"}, "signer_role_not_allowed"),
    ],
)
def test_multisigner_evidence_checks_every_signer_policy(
    context_changes: dict[str, str],
    expected: str,
    two_signer_context: eligibility.SyntheticTrustContext,
    crypto: Crypto,
    other_crypto: Crypto,
) -> None:
    reviewer, second = two_signer_context.signers
    selected = replace(
        two_signer_context,
        signers=(
            reviewer,
            replace(second, context=second.context.model_copy(update=context_changes)),
        ),
    )
    sign, verify = crypto
    cosign, _ = other_crypto
    envelope = signed_envelope(signed_claim(selected), sign, cosign=(cosign,))
    result = eligibility.assess_synthetic_eligibility(envelope, context=selected, verifier=verify)
    assert (result.reason, result.outcome, result.authorization_effect) == (
        expected,
        "inconclusive",
        "none",
    )


def test_fixture_requires_no_candidate_replay_or_event_time_obligation(crypto: Crypto) -> None:
    context = trusted_context()
    original = signed_claim(context)
    required_replay = original.replay.model_copy(
        update={
            "applicability": "required",
            "sequence": 1,
            "nonapplicability_evidence_digest": None,
        }
    )
    required_time = original.time.model_copy(
        update={
            "event_time_requirement": "required",
            "authenticated_event_time": NOW,
            "event_time_evidence_digest": STATUS,
            "event_time_nonapplicability_evidence_digest": None,
        }
    )
    for changes in (
        {"candidate_digest": STATUS},
        {"candidate_applicability_policy_digest": STATUS},
        {"replay": required_replay},
        {"replay": original.replay.model_copy(update={"nonapplicability_evidence_digest": STATUS})},
        {"time": required_time},
    ):
        result = evaluate(context, signed_claim(context, **changes), crypto)
        assert (result.reason, result.outcome) == ("unsupported_claim_context", "inconclusive")

    unexpected_time = original.time.model_copy(
        update={"event_time_nonapplicability_evidence_digest": STATUS}
    )
    result = evaluate(context, signed_claim(context, time=unexpected_time), crypto)
    assert (result.reason, result.outcome) == ("time_mismatch", "inconclusive")
