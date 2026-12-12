"""Bounded detached-signature serialization and provenance inspection.

This method-local TRUST-01A slice uses the accepted D wire contracts unchanged.
It neither signs nor obtains keys. A caller-owned public verifier can check
signature mathematics against independently supplied public key bytes; no key
authority, policy admission, freshness, replay state, or evidence truth follows.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from typing import Final, Literal, Protocol

from agent_assure.canonical.jcs import canonical_bytes
from agent_assure.canonical.v1 import inspect_v1_original_content, signature_envelope_digest
from agent_assure.schema.run import StructuredFieldOrigin
from agent_assure.schema.v1_base import V1_WRITER_SCHEMA_VERSION, require_unicode_scalars
from agent_assure.schema.v1_identity import (
    MAX_RUNTIME_SIGNATURES,
    MAX_RUNTIME_SIGNED_CLAIM_BYTES,
    RuntimeSignedClaim,
    SignatureEnvelope,
    _decode_runtime_base64,
)

SIGNATURE_CONTRACT: Final = "signature-envelope/v1"
MAX_CLAIM_SCOPES: Final = 64
_PLACEHOLDER_DIGEST: Final = "sha256:" + "0" * 64
Base64Transport = Literal["standard", "urlsafe"]


def _sha256(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _identifier(value: object) -> None:
    if type(value) is not str or not 0 < len(value) <= 512:
        raise ValueError("expected a bounded exact nonempty identifier")
    require_unicode_scalars(value)


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding of actual bytes, without signing.

    Count UTF-8 *bytes* rather than Unicode code points. No normalization,
    base64 text, transport metadata, or JSON re-encoding enters the frame.
    The D runtime profile supplies the exact registered type and payload.
    """
    _identifier(payload_type)
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_RUNTIME_SIGNED_CLAIM_BYTES:
        raise ValueError("expected bounded nonempty runtime signed payload bytes")
    kind = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(kind)).encode("ascii")
        + b" "
        + kind
        + b" "
        + (str(len(payload)).encode("ascii") + b" " + payload)
    )


@dataclass(frozen=True, slots=True)
class PreparedRuntimeClaim:
    """Exact bytes to inspect or supply to an external process; not a signature."""

    claim: RuntimeSignedClaim
    payload: bytes
    payload_digest: str
    pae: bytes
    pae_digest: str
    authorization_effect: Literal["none"] = field(default="none", init=False)


def prepare_runtime_claim(claim: RuntimeSignedClaim) -> PreparedRuntimeClaim:
    """Revalidate the D claim and derive canonical RFC 8785 payload and frame."""
    if type(claim) is not RuntimeSignedClaim:
        raise ValueError("expected an exact typed runtime claim")
    checked = RuntimeSignedClaim.model_validate(claim)
    payload = canonical_bytes(checked.model_dump(mode="json"))
    pae = dsse_pae(checked.payload_type, payload)
    return PreparedRuntimeClaim(checked, payload, _sha256(payload), pae, _sha256(pae))


@dataclass(frozen=True, slots=True)
class DetachedSignatureBytes:
    """Already detached bytes; key identifiers are transport hints only."""

    key_id: str
    signature: bytes

    def __post_init__(self) -> None:
        _identifier(self.key_id)
        if type(self.signature) is not bytes or len(self.signature) != 64:
            raise ValueError("Ed25519 requires exactly 64 detached signature bytes")


@dataclass(frozen=True, slots=True)
class RuntimeSignatureReadback:
    """Exact transport and canonical claim measurements, never authentication."""

    original_bytes: bytes
    original_sha256: str
    envelope_digest: str
    canonical_envelope_bytes: bytes
    envelope: SignatureEnvelope
    prepared: PreparedRuntimeClaim
    detached_signatures: tuple[DetachedSignatureBytes, ...]
    authorization_effect: Literal["none"] = field(default="none", init=False)


def inspect_runtime_signature(
    raw_envelope: bytes,
    *,
    expected_original_sha256: str,
    expected_envelope_digest: str,
) -> RuntimeSignatureReadback:
    """Inspect actual bytes against independent exact original/projection pins."""
    measured = inspect_v1_original_content(
        raw_envelope,
        expected_contract_id=SIGNATURE_CONTRACT,
        expected_original_sha256=expected_original_sha256,
        expected_projection_digest=expected_envelope_digest,
    )
    envelope = SignatureEnvelope.model_validate(json.loads(measured.canonical_original_bytes))
    prepared = prepare_runtime_claim(envelope.claim)
    actual_payload = _decode_runtime_base64(
        envelope.dsse.payload, maximum_bytes=MAX_RUNTIME_SIGNED_CLAIM_BYTES
    )
    # D already enforces these bindings; retain the same exact-byte boundary
    # when deriving the actual DSSE frame and raw signatures for this adapter.
    if actual_payload != prepared.payload or envelope.payload_digest != prepared.payload_digest:
        raise ValueError("detached payload differs from the exact canonical claim")
    signatures = tuple(
        DetachedSignatureBytes(row.keyid, _decode_runtime_base64(row.sig, maximum_bytes=64))
        for row in envelope.dsse.signatures
    )
    return RuntimeSignatureReadback(
        raw_envelope,
        measured.original_sha256,
        measured.projection_digest,
        measured.canonical_original_bytes,
        envelope,
        prepared,
        signatures,
    )


def serialize_detached_envelope(
    claim: RuntimeSignedClaim,
    signatures: tuple[DetachedSignatureBytes, ...],
    *,
    transport: Base64Transport,
) -> RuntimeSignatureReadback:
    """Serialize supplied detached bytes; no signer or key acquisition exists."""
    if type(transport) is not str or transport not in ("standard", "urlsafe"):
        raise ValueError("expected explicit standard or URL-safe padded transport")
    if type(signatures) is not tuple or not 1 <= len(signatures) <= MAX_RUNTIME_SIGNATURES:
        raise ValueError("expected bounded exact detached signature roster")
    if any(type(row) is not DetachedSignatureBytes for row in signatures):
        raise ValueError("expected exact detached signature byte rows")
    prepared = prepare_runtime_claim(claim)
    if tuple(row.key_id for row in signatures) != tuple(
        row.key_id for row in prepared.claim.signers
    ):
        raise ValueError("detached signature roster differs from exact signed key identifiers")

    def encode(raw: bytes) -> str:
        encoder = base64.b64encode if transport == "standard" else base64.urlsafe_b64encode
        return encoder(raw).decode("ascii")

    value = {
        "contract_id": SIGNATURE_CONTRACT,
        "artifact_kind": "signature-envelope",
        "schema_version": V1_WRITER_SCHEMA_VERSION,
        "self_digest": _PLACEHOLDER_DIGEST,
        "claim": prepared.claim.model_dump(mode="json"),
        "payload_digest": prepared.payload_digest,
        "dsse": {
            "payloadType": prepared.claim.payload_type,
            "payload": encode(prepared.payload),
            "signatures": [
                {"keyid": row.key_id, "sig": encode(row.signature)} for row in signatures
            ],
        },
    }
    envelope_digest = signature_envelope_digest(value)
    value["self_digest"] = envelope_digest
    original = canonical_bytes(value)
    # The writer measures its own produced bytes. A subsequent reader must
    # acquire its expected commitments independently, not trust this output.
    return inspect_runtime_signature(
        original,
        expected_original_sha256=_sha256(original),
        expected_envelope_digest=envelope_digest,
    )


@dataclass(frozen=True, slots=True)
class SuppliedPublicKey:
    """Independent caller input; the key-id text alone never selects authority."""

    key_id: str
    public_key_bytes: bytes

    def __post_init__(self) -> None:
        _identifier(self.key_id)
        if type(self.public_key_bytes) is not bytes or len(self.public_key_bytes) != 32:
            raise ValueError("Ed25519 requires exactly 32 public key bytes")


class PublicSignatureVerifier(Protocol):
    """Caller-owned native/public verifier; raise on failure, return None on completion."""

    def __call__(self, public_key: bytes, pae: bytes, signature: bytes, /) -> None: ...


@dataclass(frozen=True, slots=True)
class PublicKeyVerificationObservation:
    """Supplied-key callback completion, not independently established trust."""

    readback: RuntimeSignatureReadback
    checked_public_key_digests: tuple[tuple[str, str], ...]
    verification_effect: Literal["supplied_key_math_only"] = field(
        default="supplied_key_math_only", init=False
    )
    authority_established: Literal[False] = field(default=False, init=False)
    independence_established: Literal[False] = field(default=False, init=False)
    authorization_effect: Literal["none"] = field(default="none", init=False)


def verify_runtime_signatures(
    raw_envelope: bytes,
    *,
    expected_original_sha256: str,
    expected_envelope_digest: str,
    supplied_keys: tuple[SuppliedPublicKey, ...],
    verifier: PublicSignatureVerifier,
) -> PublicKeyVerificationObservation:
    """Recheck actual bytes and every exact supplied-key/signature pair.

    Never resolve a key from the envelope, trust a callback Boolean, or treat
    checked signature mathematics as a policy/freshness/authority result.
    """
    if type(supplied_keys) is not tuple or not 1 <= len(supplied_keys) <= MAX_RUNTIME_SIGNATURES:
        raise ValueError("expected bounded exact supplied public-key roster")
    if any(type(row) is not SuppliedPublicKey for row in supplied_keys) or not callable(verifier):
        raise ValueError("expected exact supplied-key rows and caller-owned verifier")
    readback = inspect_runtime_signature(
        raw_envelope,
        expected_original_sha256=expected_original_sha256,
        expected_envelope_digest=expected_envelope_digest,
    )
    if tuple(row.key_id for row in supplied_keys) != tuple(
        row.key_id for row in readback.detached_signatures
    ):
        raise ValueError("supplied public-key roster does not match the exact signed contexts")
    checked: list[tuple[str, str]] = []
    for key, signature in zip(supplied_keys, readback.detached_signatures, strict=True):
        result: object = verifier(key.public_key_bytes, readback.prepared.pae, signature.signature)  # type: ignore[func-returns-value]
        if result is not None:
            raise ValueError("public verifier must raise on failure, never return a success flag")
        checked.append((key.key_id, _sha256(key.public_key_bytes)))
    return PublicKeyVerificationObservation(readback, tuple(checked))


@dataclass(frozen=True, slots=True)
class DeclaredProvenanceContext:
    """Untrusted historical declaration, not an admitted observation mechanism."""

    origin: StructuredFieldOrigin
    claim_scope_id: str
    tenant_id: str
    run_id: str
    service_name: str | None = None

    def __post_init__(self) -> None:
        if type(self.origin) is not StructuredFieldOrigin:
            raise ValueError("expected an existing exact StructuredFieldOrigin")
        for identity in (self.claim_scope_id, self.tenant_id, self.run_id):
            _identifier(identity)
        if self.service_name is not None:
            _identifier(self.service_name)


@dataclass(frozen=True, slots=True)
class ExpectedProvenanceContext:
    """Caller-owned exact context for comparison; no policy admission performed."""

    claim_scope_id: str
    tenant_id: str
    run_id: str

    def __post_init__(self) -> None:
        for identity in (self.claim_scope_id, self.tenant_id, self.run_id):
            _identifier(identity)


@dataclass(frozen=True, slots=True)
class ProvenanceInspection:
    declared: DeclaredProvenanceContext
    expected: ExpectedProvenanceContext
    supplied_scope_roster_digest: str
    execution_status: Literal["invalid", "valid"]
    disposition: Literal["unknown_scope", "context_mismatch", "inspection_only"]
    declared_context_matches: bool
    detached_signature_observation: PublicKeyVerificationObservation | None
    signature_claim_tenant_matches_declaration: bool | None
    # The D runtime claim uses opaque policy scope handles, not the observation
    # claim-scope registry. It has no raw run/origin fields. A detached signature
    # observation cannot be silently joined to these declared facts.
    signed_subject_binding_established: Literal[False] = field(default=False, init=False)
    independent_approval_eligible: Literal[False] = field(default=False, init=False)
    eligible: Literal[False] = field(default=False, init=False)
    independence_established: Literal[False] = field(default=False, init=False)
    authorization_effect: Literal["none"] = field(default="none", init=False)

    @property
    def origin(self) -> StructuredFieldOrigin:
        return self.declared.origin


def inspect_observation_provenance(
    declared: DeclaredProvenanceContext,
    expected: ExpectedProvenanceContext,
    *,
    supplied_closed_claim_scopes: tuple[str, ...],
    signature_observation: PublicKeyVerificationObservation | None = None,
) -> ProvenanceInspection:
    """Preserve declarations and compare explicit context, never promote origin.

    The closed scope roster must be supplied independently by the caller. Its
    measured identity and lexical checks are not authenticated policy resolution.
    A matching scope/run/tenant is only inspection, hence cannot make a legacy
    source or signed self-report independent. Operational TRUST-02 is separate.
    """
    if (
        type(declared) is not DeclaredProvenanceContext
        or type(expected) is not ExpectedProvenanceContext
    ):
        raise ValueError("expected exact declared and independently supplied context")
    if (
        type(supplied_closed_claim_scopes) is not tuple
        or not 1 <= len(supplied_closed_claim_scopes) <= MAX_CLAIM_SCOPES
    ):
        raise ValueError("expected a bounded explicit closed claim-scope roster")
    for scope in supplied_closed_claim_scopes:
        _identifier(scope)
    if supplied_closed_claim_scopes != tuple(
        sorted(set(supplied_closed_claim_scopes), key=lambda scope: scope.encode("utf-8"))
    ):
        raise ValueError("claim-scope roster must be unique and canonically ordered")
    if (
        signature_observation is not None
        and type(signature_observation) is not PublicKeyVerificationObservation
    ):
        raise ValueError("detached signature observation must be an explicit typed readback")
    roster_digest = _sha256(canonical_bytes(list(supplied_closed_claim_scopes)))
    known = set(supplied_closed_claim_scopes)
    signed_tenant_matches = (
        None
        if signature_observation is None
        else signature_observation.readback.prepared.claim.tenant_id == declared.tenant_id
    )
    if declared.claim_scope_id not in known or expected.claim_scope_id not in known:
        return ProvenanceInspection(
            declared,
            expected,
            roster_digest,
            "invalid",
            "unknown_scope",
            False,
            signature_observation,
            signed_tenant_matches,
        )
    matches = (declared.claim_scope_id, declared.tenant_id, declared.run_id) == (
        expected.claim_scope_id,
        expected.tenant_id,
        expected.run_id,
    )
    return ProvenanceInspection(
        declared,
        expected,
        roster_digest,
        "valid",
        "inspection_only" if matches else "context_mismatch",
        matches,
        signature_observation,
        signed_tenant_matches,
    )
