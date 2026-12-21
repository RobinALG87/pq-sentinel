"""Authenticated PQ/hybrid binary envelope framing, sealing, opening, and inspection.

Wire format (`PQEV1\\x00`, all integers big-endian unsigned):
  SIGNED_BODY:
    HEADER_BYTES:
      magic[6]         = b"PQEV1\\x00"
      suite_id[2]      = u16 BE
      flags[2]         = u16 BE (must be 0x0000 in v1)
      sender_id[32]    = SHA3-256 sender signing key ID
      recipient_id[32] = SHA3-256 recipient encryption key ID
      context_len[2]   = u16 BE (0..1024)
      context[context_len]
      ct_pq_len[2]     = u16 BE (exact suite ML-KEM ciphertext size)
      ct_pq[ct_pq_len]
      ct_cl_len[2]     = u16 BE (exact suite classical ephemeral pk size; 0 if PQ-only)
      ct_cl[ct_cl_len]
    PAYLOAD_SECTION:
      ct_aead_len[4]   = u32 BE (>= 16 for GCM tag)
      ct_aead[ct_aead_len] = AEAD(key, nonce, plaintext, aad=SHA3-256(HEADER_BYTES))
                         (suite AEAD: AES-256-GCM; ChaCha20-Poly1305 for suite 0x0004)
  SIGNATURE_SECTION:
    sig_pq_len[2]      = u16 BE (exact suite ML-DSA signature size)
    sig_pq[sig_pq_len] = ML-DSA.Sign(sk_pq, SIGNED_BODY, context=b"pqenv-v1-sig:" + suite_be)
    sig_cl_len[2]      = u16 BE (exact suite classical sig size; 0 if PQ-only)
    sig_cl[sig_cl_len] = Classical.Sign(sk_cl, b"pqenv-v1-sig-cl:" + suite_be + SHA3-256(SIGNED_BODY))

Security ordering on `open_envelope`:
  0. Fail-closed gates: an explicit `policy` is
     REQUIRED (`policy=None` raises PolicyViolationError) and key arguments are
     role-validated with `isinstance` (KeyValidationError) BEFORE any parsing,
     crypto, or plaintext output.
  1. Strict bounded parsing (size cap, exact field lengths, zero trailing bytes).
  2. Policy check (suite retirement & key revocations) BEFORE crypto.
  3. Suite / sender_id / recipient_id / context verification.
  4. Full signature verification (PQ + classical if hybrid) BEFORE decapsulation.
  5. KEM decapsulation + SP 800-227 §4.6.2 combiner + suite-AEAD verify-and-decrypt.
  6. Plaintext returned ONLY after full AEAD authentication succeeds (zero streaming leak).

Key and input hardening: keys must carry the registry suite of the wire
(full-definition identity, not just the integer id); classical sign/verify/KEM
dispatch on that registry suite; ECDSA-P384 signatures are emitted low-S (high-S
still verifies, for compatibility); context/plaintext types are strict and the
size cap is checked before copying.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, x448, x25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from .combiner import derive_aead_key_and_nonce
from .errors import (
    AuthenticationError,
    DecryptionError,
    EnvelopeFormatError,
    KeyValidationError,
    PolicyViolationError,
)
from .keys import (
    EncryptionKeyPair,
    EncryptionPublicKey,
    SigningKeyPair,
    SigningPublicKey,
    _dump_p384_public,
    _load_p384_public,
)
from .policy import PeerPolicy, PolicyDecision
from .suites import SUITE_BY_ID, SuiteSpec

MAGIC = b"PQEV1\x00"
V1_FLAGS = 0x0000
MAX_CONTEXT_BYTES = 1024
DEFAULT_MAX_ENVELOPE_BYTES = 16 * 1024 * 1024  # 16 MiB
GCM_TAG_LEN = 16
P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973


@dataclass(frozen=True, slots=True)
class EnvelopeInfo:
    """Non-secret metadata extracted from an envelope (safe to inspect without keys)."""

    suite: SuiteSpec
    flags: int
    sender_id: bytes
    recipient_id: bytes
    context: bytes
    ct_pq_len: int
    ct_cl_len: int
    ct_aead_len: int
    sig_pq_len: int
    sig_cl_len: int
    total_bytes: int
    header_hash: bytes
    policy_decision: PolicyDecision | None = None

    @property
    def sender_id_hex(self) -> str:
        return self.sender_id.hex()

    @property
    def recipient_id_hex(self) -> str:
        return self.recipient_id.hex()

    @property
    def plaintext_len(self) -> int:
        return self.ct_aead_len - GCM_TAG_LEN

    @property
    def overhead_bytes(self) -> int:
        return self.total_bytes - self.plaintext_len


@dataclass(frozen=True, slots=True)
class _ParsedEnvelope:
    info: EnvelopeInfo
    header_bytes: bytes
    signed_body: bytes
    ct_pq: bytes
    ct_cl: bytes
    ct_aead: bytes
    sig_pq: bytes
    sig_cl: bytes


def context_to_bytes(value: object, what: str, max_len: int) -> bytes:
    """Strict context coercion: only `str`, `bytes`, `bytearray`, `memoryview`.

    An `int` such as 5 used to become five NUL bytes via `bytes(5)` (and a huge
    int a huge allocation). The length bound is checked before any copy.
    Raises `EnvelopeFormatError`.
    """
    if isinstance(value, str):
        if len(value) > max_len:
            raise EnvelopeFormatError(f"{what} exceeds maximum length ({len(value)} > {max_len})")
        try:
            raw = value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise EnvelopeFormatError(f"{what} is not valid UTF-8 text") from exc
    elif isinstance(value, (bytes, bytearray, memoryview)):
        size = value.nbytes if isinstance(value, memoryview) else len(value)
        if size > max_len:
            raise EnvelopeFormatError(f"{what} exceeds maximum length ({size} > {max_len})")
        raw = bytes(value)
    else:
        raise EnvelopeFormatError(f"{what} must be str or bytes, got {type(value).__name__}")
    if len(raw) > max_len:
        raise EnvelopeFormatError(f"{what} exceeds maximum length ({len(raw)} > {max_len})")
    return raw


def _key_suite(key: object) -> SuiteSpec:
    """Return the registry SuiteSpec a key object carries, or raise `KeyValidationError`.

    Key constructors already pin the registry suite; this re-check also catches
    objects whose `suite` was swapped after construction (e.g. `object.__setattr__`).
    Classical sign/verify/KEM always dispatch on the value returned here.
    """
    suite = getattr(key, "suite", None)
    if not isinstance(suite, SuiteSpec):
        raise KeyValidationError("Key does not carry a SuiteSpec")
    registered = SUITE_BY_ID.get(int(suite.suite_id))
    if registered is None or (suite is not registered and suite != registered):
        raise KeyValidationError(
            f"Key suite 0x{int(suite.suite_id):04x} is not the registered suite definition"
        )
    return registered


def _require_suite_match(wire_suite: SuiteSpec, what: str, **keys: object) -> None:
    """Require every key to carry exactly the registry suite of the wire/seal suite.

    Compares registry identity (full definition), not just the integer id.
    """
    key_suites = {name: _key_suite(key) for name, key in keys.items()}
    if any(s is not wire_suite for s in key_suites.values()):
        detail = ", ".join(f"{name}=0x{int(s.suite_id):04x}" for name, s in key_suites.items())
        raise KeyValidationError(f"Suite mismatch: {what}=0x{int(wire_suite.suite_id):04x}, {detail}")


def _sig_pq_context(suite: SuiteSpec) -> bytes:
    return b"pqenv-v1-sig:" + struct.pack(">H", int(suite.suite_id))


def _sig_cl_message(suite: SuiteSpec, signed_body: bytes) -> bytes:
    digest = hashlib.sha3_256(signed_body).digest()
    return b"pqenv-v1-sig-cl:" + struct.pack(">H", int(suite.suite_id)) + digest


def _parse_envelope(data: bytes, *, max_bytes: int = DEFAULT_MAX_ENVELOPE_BYTES) -> _ParsedEnvelope:
    if not isinstance(data, (bytes, bytearray)):
        raise EnvelopeFormatError("Envelope input must be bytes")
    # Bound the size BEFORE copying the caller's buffer.
    claimed = len(data)
    if claimed > max_bytes:
        raise EnvelopeFormatError(f"Envelope exceeds max_bytes ({claimed} > {max_bytes})")
    raw = bytes(data)
    total = len(raw)
    if total > max_bytes:
        raise EnvelopeFormatError(f"Envelope exceeds max_bytes ({total} > {max_bytes})")
    # Minimum header: magic(6) + suite(2) + flags(2) + sender(32) + recip(32) + ctx_len(2) = 76
    if total < 76:
        raise EnvelopeFormatError(f"Envelope too short ({total} bytes)")
    if raw[:6] != MAGIC:
        raise EnvelopeFormatError("Invalid envelope magic header")

    suite_id_raw, flags = struct.unpack(">HH", raw[6:10])
    if flags != V1_FLAGS:
        raise EnvelopeFormatError(f"Unsupported non-zero envelope flags: 0x{flags:04x}")
    suite = SUITE_BY_ID.get(suite_id_raw)
    if suite is None:
        raise EnvelopeFormatError(f"Unknown suite_id in envelope: 0x{suite_id_raw:04x}")

    sender_id = raw[10:42]
    recipient_id = raw[42:74]
    pos = 74

    def _take_u16() -> int:
        nonlocal pos
        if pos + 2 > total:
            raise EnvelopeFormatError("Truncated u16 length field")
        (val,) = struct.unpack(">H", raw[pos : pos + 2])
        pos += 2
        return int(val)

    def _take_u32() -> int:
        nonlocal pos
        if pos + 4 > total:
            raise EnvelopeFormatError("Truncated u32 length field")
        (val,) = struct.unpack(">I", raw[pos : pos + 4])
        pos += 4
        return int(val)

    def _take_bytes(length: int, name: str) -> bytes:
        nonlocal pos
        if pos + length > total:
            raise EnvelopeFormatError(f"Truncated {name}: expected {length} bytes")
        out = raw[pos : pos + length]
        pos += length
        return out

    context_len = _take_u16()
    if context_len > MAX_CONTEXT_BYTES:
        raise EnvelopeFormatError(
            f"Context exceeds maximum length ({context_len} > {MAX_CONTEXT_BYTES})"
        )
    context = _take_bytes(context_len, "context")

    ct_pq_len = _take_u16()
    if ct_pq_len != suite.kem_pq_ct_len:
        raise EnvelopeFormatError(
            f"Invalid {suite.pq_kem} ciphertext length: got {ct_pq_len}, expected {suite.kem_pq_ct_len}"
        )
    ct_pq = _take_bytes(ct_pq_len, "ct_pq")

    ct_cl_len = _take_u16()
    if ct_cl_len != suite.kem_cl_ct_len:
        raise EnvelopeFormatError(
            f"Invalid classical KEM ciphertext length: got {ct_cl_len}, expected {suite.kem_cl_ct_len}"
        )
    ct_cl = _take_bytes(ct_cl_len, "ct_cl")

    header_end = pos
    header_bytes = raw[:header_end]
    header_hash = hashlib.sha3_256(header_bytes).digest()

    ct_aead_len = _take_u32()
    if ct_aead_len < GCM_TAG_LEN:
        raise EnvelopeFormatError(f"AEAD ciphertext shorter than GCM tag ({ct_aead_len} bytes)")
    ct_aead = _take_bytes(ct_aead_len, "ct_aead")

    signed_body_end = pos
    signed_body = raw[:signed_body_end]

    sig_pq_len = _take_u16()
    if sig_pq_len != suite.sig_pq_len:
        raise EnvelopeFormatError(
            f"Invalid {suite.pq_sig} signature length: got {sig_pq_len}, expected {suite.sig_pq_len}"
        )
    sig_pq = _take_bytes(sig_pq_len, "sig_pq")

    sig_cl_len = _take_u16()
    if sig_cl_len != suite.sig_cl_len:
        raise EnvelopeFormatError(
            f"Invalid classical signature length: got {sig_cl_len}, expected {suite.sig_cl_len}"
        )
    sig_cl = _take_bytes(sig_cl_len, "sig_cl")

    if pos != total:
        raise EnvelopeFormatError(f"Trailing bytes after envelope ({total - pos} extra bytes)")

    info = EnvelopeInfo(
        suite=suite,
        flags=flags,
        sender_id=sender_id,
        recipient_id=recipient_id,
        context=context,
        ct_pq_len=ct_pq_len,
        ct_cl_len=ct_cl_len,
        ct_aead_len=ct_aead_len,
        sig_pq_len=sig_pq_len,
        sig_cl_len=sig_cl_len,
        total_bytes=total,
        header_hash=header_hash,
    )
    return _ParsedEnvelope(
        info=info,
        header_bytes=header_bytes,
        signed_body=signed_body,
        ct_pq=ct_pq,
        ct_cl=ct_cl,
        ct_aead=ct_aead,
        sig_pq=sig_pq,
        sig_cl=sig_cl,
    )


def inspect_envelope(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_ENVELOPE_BYTES,
) -> EnvelopeInfo:
    """Parse and validate framing metadata without decrypting or needing any keys."""
    return _parse_envelope(data, max_bytes=max_bytes).info


def make_aead(suite: SuiteSpec, key: bytes) -> AESGCM | ChaCha20Poly1305:
    """Instantiate the suite-pinned AEAD cipher (`AES-256-GCM` or `ChaCha20-Poly1305`)."""
    if suite.aead == "AES-256-GCM":
        return AESGCM(key)
    if suite.aead == "ChaCha20-Poly1305":
        return ChaCha20Poly1305(key)
    raise KeyValidationError(f"Unsupported AEAD algorithm: {suite.aead}")


def encapsulate_classical(recipient: EncryptionPublicKey) -> tuple[bytes, bytes]:
    """Return (ss_cl, ct_cl) for the suite's classical KEM component."""
    if not _key_suite(recipient).is_hybrid:
        return b"", b""
    cl_pub = recipient.classical_object()
    assert cl_pub is not None
    if recipient.suite.classical_kem == "X25519":
        assert isinstance(cl_pub, x25519.X25519PublicKey)
        eph_sk = x25519.X25519PrivateKey.generate()
        ss_cl = eph_sk.exchange(cl_pub)
        if not any(ss_cl):
            raise DecryptionError("Degenerate all-zero X25519 shared secret")
        return ss_cl, eph_sk.public_key().public_bytes_raw()
    if recipient.suite.classical_kem == "X448":
        assert isinstance(cl_pub, x448.X448PublicKey)
        eph_x448 = x448.X448PrivateKey.generate()
        ss_cl = eph_x448.exchange(cl_pub)
        if not any(ss_cl):
            raise DecryptionError("Degenerate all-zero X448 shared secret")
        return ss_cl, eph_x448.public_key().public_bytes_raw()
    if recipient.suite.classical_kem == "ECDH-P384":
        assert isinstance(cl_pub, ec.EllipticCurvePublicKey)
        eph_ec = ec.generate_private_key(ec.SECP384R1())
        ss_cl = eph_ec.exchange(ec.ECDH(), cl_pub)
        if not any(ss_cl):
            raise DecryptionError("Degenerate all-zero P-384 shared secret")
        return ss_cl, _dump_p384_public(eph_ec.public_key())
    raise KeyValidationError(f"Unsupported classical KEM: {recipient.suite.classical_kem}")


def decapsulate_classical(recipient: EncryptionKeyPair, ct_cl: bytes) -> bytes:
    """Return ss_cl from recipient private key and ephemeral classical public key."""
    if not _key_suite(recipient).is_hybrid:
        if ct_cl:
            raise DecryptionError("Unexpected classical KEM ciphertext for a PQ-only suite")
        return b""
    cl_sk = recipient.classical_object()
    assert cl_sk is not None
    try:
        if recipient.suite.classical_kem == "X25519":
            assert isinstance(cl_sk, x25519.X25519PrivateKey)
            eph_pub = x25519.X25519PublicKey.from_public_bytes(ct_cl)
            ss_cl = cl_sk.exchange(eph_pub)
        elif recipient.suite.classical_kem == "X448":
            assert isinstance(cl_sk, x448.X448PrivateKey)
            eph_x448_pub = x448.X448PublicKey.from_public_bytes(ct_cl)
            ss_cl = cl_sk.exchange(eph_x448_pub)
        elif recipient.suite.classical_kem == "ECDH-P384":
            assert isinstance(cl_sk, ec.EllipticCurvePrivateKey)
            eph_ec_pub = _load_p384_public(ct_cl)
            ss_cl = cl_sk.exchange(ec.ECDH(), eph_ec_pub)
        else:
            raise KeyValidationError(f"Unsupported classical KEM: {recipient.suite.classical_kem}")
    except Exception as exc:
        raise DecryptionError("Classical KEM decapsulation failed") from exc
    if not any(ss_cl):
        raise DecryptionError("Degenerate all-zero classical shared secret")
    return ss_cl


def sign_classical_message(sender: SigningKeyPair, cl_msg: bytes) -> bytes:
    """Sign an arbitrary domain-separated classical message using the suite's classical signer.

    ECDSA-P384 signatures are emitted in low-S form (`s <= n/2`). This
    is the standard normalization of an ordinary ECDSA signature produced by
    OpenSSL (`(r, n - s)` is the other valid encoding), not a new primitive.
    Verification still accepts high-S for compatibility with existing envelopes
    (strict high-S rejection is a deliberately deferred design decision).
    """
    suite = _key_suite(sender)
    if not suite.is_hybrid:
        return b""
    cl_sk = sender.classical_object()
    assert cl_sk is not None
    if suite.classical_sig == "Ed25519":
        assert isinstance(cl_sk, ed25519.Ed25519PrivateKey)
        return cl_sk.sign(cl_msg)
    if suite.classical_sig == "Ed448":
        assert isinstance(cl_sk, ed448.Ed448PrivateKey)
        return cl_sk.sign(cl_msg)
    if suite.classical_sig == "ECDSA-P384":
        assert isinstance(cl_sk, ec.EllipticCurvePrivateKey)
        der_sig = cl_sk.sign(cl_msg, ec.ECDSA(hashes.SHA384()))
        r, s = decode_dss_signature(der_sig)
        if s > P384_ORDER // 2:
            s = P384_ORDER - s
        return r.to_bytes(48, "big") + s.to_bytes(48, "big")
    raise KeyValidationError(f"Unsupported classical signature: {suite.classical_sig}")


def verify_classical_message(sender: SigningPublicKey, sig_cl: bytes, cl_msg: bytes) -> None:
    """Verify a classical signature over `cl_msg` using the suite's classical verifier.

    Dispatches on the key's *registry* suite; a key whose suite is not
    the registered definition raises `KeyValidationError` instead of silently
    skipping verification. For a PQ-only suite the only valid `sig_cl` is empty.
    """
    suite = _key_suite(sender)
    if not suite.is_hybrid:
        if sig_cl:
            raise AuthenticationError("Unexpected classical signature for a PQ-only suite")
        return
    cl_pk = sender.classical_object()
    assert cl_pk is not None
    try:
        if suite.classical_sig == "Ed25519":
            assert isinstance(cl_pk, ed25519.Ed25519PublicKey)
            cl_pk.verify(sig_cl, cl_msg)
            return
        if suite.classical_sig == "Ed448":
            assert isinstance(cl_pk, ed448.Ed448PublicKey)
            cl_pk.verify(sig_cl, cl_msg)
            return
        if suite.classical_sig == "ECDSA-P384":
            assert isinstance(cl_pk, ec.EllipticCurvePublicKey)
            if len(sig_cl) != 96:
                raise AuthenticationError("ECDSA-P384 signature must be 96 bytes (r || s)")
            r = int.from_bytes(sig_cl[:48], "big")
            s = int.from_bytes(sig_cl[48:], "big")
            if not (1 <= r < P384_ORDER and 1 <= s < P384_ORDER):
                raise AuthenticationError("ECDSA-P384 signature component out of range")
            der_sig = encode_dss_signature(r, s)
            cl_pk.verify(der_sig, cl_msg, ec.ECDSA(hashes.SHA384()))
            return
    except AuthenticationError:
        raise
    except InvalidSignature as exc:
        raise AuthenticationError(f"{suite.classical_sig} signature verification failed") from exc
    except Exception as exc:
        raise AuthenticationError(f"{suite.classical_sig} signature verification error") from exc
    raise KeyValidationError(f"Unsupported classical signature: {suite.classical_sig}")


def _sign_classical(sender: SigningKeyPair, signed_body: bytes) -> bytes:
    return sign_classical_message(sender, _sig_cl_message(_key_suite(sender), signed_body))


def _verify_classical(sender: SigningPublicKey, sig_cl: bytes, signed_body: bytes) -> None:
    verify_classical_message(sender, sig_cl, _sig_cl_message(_key_suite(sender), signed_body))


def _validate_key_role(key: object, expected: type[object], *, func: str, role: str) -> None:
    """Boundary guard: reject wrong-typed key objects with KeyValidationError.

    Dynamic callers can ignore type hints; without this check a wrong-role key
    fails later with a raw AttributeError outside the PQEnvError hierarchy.
    Runs before any crypto at seal/open boundaries.
    """
    if not isinstance(key, expected):
        raise KeyValidationError(
            f"{func}: {role} must be a {expected.__name__}, got {type(key).__name__}"
        )


def seal_envelope(
    plaintext: bytes,
    *,
    sender: SigningKeyPair,
    recipient: EncryptionPublicKey,
    context: bytes | str = b"",
    policy: PeerPolicy | None = None,
) -> bytes:
    """Encrypt and authenticate `plaintext` into a canonical `PQEV1` envelope.

    Fail-closed: `policy` is REQUIRED (`None` raises
    PolicyViolationError before any crypto) and key roles are strictly
    validated (KeyValidationError) at this boundary.
    """
    # Fail closed when no policy is supplied — before any crypto or output.
    if policy is None:
        raise PolicyViolationError(
            "seal_envelope requires an explicit PeerPolicy; policy=None is refused "
            "(fail-closed). Pass PeerPolicy.default(policy_id=...) "
            "for ordinary local use."
        )
    # Strict key-role validation at the seal boundary.
    _validate_key_role(sender, SigningKeyPair, func="seal_envelope", role="sender")
    _validate_key_role(recipient, EncryptionPublicKey, func="seal_envelope", role="recipient")
    # Both keys must carry the identical registry suite (not just equal ids).
    suite = _key_suite(recipient)
    _require_suite_match(suite, "recipient", sender=sender)
    # Strict input types; no `bytes(int)` zero-fill, no raw TypeError.
    if not isinstance(plaintext, (bytes, bytearray, memoryview)):
        raise EnvelopeFormatError(f"Plaintext must be bytes-like, got {type(plaintext).__name__}")
    ctx_bytes = context_to_bytes(context, "Context", MAX_CONTEXT_BYTES)

    policy.check_seal(int(suite.suite_id), sender.key_id_hex, recipient.key_id_hex, ctx_bytes)

    # 1. Encapsulate PQ (FIPS 203 ML-KEM) + optional classical ECDH
    ss_pq, ct_pq = recipient.pq_object().encapsulate()
    ss_cl, ct_cl = encapsulate_classical(recipient)

    # 2. Construct canonical header and header hash
    header_bytes = b"".join(
        [
            MAGIC,
            struct.pack(">HH", int(suite.suite_id), V1_FLAGS),
            sender.key_id,
            recipient.key_id,
            struct.pack(">H", len(ctx_bytes)),
            ctx_bytes,
            struct.pack(">H", len(ct_pq)),
            ct_pq,
            struct.pack(">H", len(ct_cl)),
            ct_cl,
        ]
    )
    header_hash = hashlib.sha3_256(header_bytes).digest()

    # 3. Derive AEAD key & nonce via NIST SP 800-227 §4.6.2 context-bound combiner
    aead_key, aead_nonce = derive_aead_key_and_nonce(
        suite=suite,
        ss_pq=ss_pq,
        ss_cl=ss_cl,
        pk_pq=recipient.pk_pq,
        ct_pq=ct_pq,
        pk_cl=recipient.pk_cl,
        ct_cl=ct_cl,
        sender_id=sender.key_id,
        recipient_id=recipient.key_id,
        header_hash=header_hash,
    )

    # 4. Encrypt & authenticate payload with suite AEAD (AAD = header_hash)
    ct_aead = make_aead(suite, aead_key).encrypt(aead_nonce, plaintext, header_hash)

    # 5. Encrypt-then-Sign over the complete signed_body (header + AEAD ciphertext/tag)
    signed_body = header_bytes + struct.pack(">I", len(ct_aead)) + ct_aead
    sig_pq = sender.pq_object().sign(signed_body, context=_sig_pq_context(suite))
    sig_cl = _sign_classical(sender, signed_body)

    return b"".join(
        [
            signed_body,
            struct.pack(">H", len(sig_pq)),
            sig_pq,
            struct.pack(">H", len(sig_cl)),
            sig_cl,
        ]
    )


def open_envelope(
    data: bytes,
    *,
    recipient: EncryptionKeyPair,
    sender: SigningPublicKey,
    expected_context: bytes | str | None = None,
    policy: PeerPolicy | None = None,
    archive_read: bool = False,
    max_bytes: int = DEFAULT_MAX_ENVELOPE_BYTES,
) -> tuple[bytes, EnvelopeInfo]:
    """Verify policy, authenticate sender, decrypt, and return `(plaintext, EnvelopeInfo)`.

    Fail-closed: `policy` is REQUIRED (`None` raises
    PolicyViolationError before any parsing, crypto, or plaintext output) and
    key roles are strictly validated (KeyValidationError) at this boundary.
    """
    # Fail closed when no policy is supplied — before parsing, crypto, or output.
    if policy is None:
        raise PolicyViolationError(
            "open_envelope requires an explicit PeerPolicy; policy=None is refused "
            "(fail-closed). Pass PeerPolicy.default(policy_id=...) "
            "for ordinary local use."
        )
    # Strict key-role validation at the open boundary.
    _validate_key_role(recipient, EncryptionKeyPair, func="open_envelope", role="recipient")
    _validate_key_role(sender, SigningPublicKey, func="open_envelope", role="sender")
    # 1. Strict bounded parsing
    parsed = _parse_envelope(data, max_bytes=max_bytes)
    info = parsed.info
    suite = info.suite

    # 2. Policy enforcement BEFORE touching decryption keys
    decision: PolicyDecision = policy.check_open(
        int(suite.suite_id),
        info.sender_id_hex,
        info.recipient_id_hex,
        info.context,
        archive_read=archive_read,
    )

    # 3. Suite, identity, and context checks. Keys must carry exactly the
    # registry suite parsed from the wire; all later dispatch uses that suite.
    _require_suite_match(suite, "envelope", recipient=recipient, sender=sender)
    if info.sender_id != sender.key_id:
        raise AuthenticationError("Envelope sender_id does not match expected sender public key")
    if info.recipient_id != recipient.key_id:
        raise AuthenticationError("Envelope recipient_id does not match recipient private key")
    if expected_context is not None:
        exp_bytes = context_to_bytes(expected_context, "expected_context", MAX_CONTEXT_BYTES)
        if info.context != exp_bytes:
            raise PolicyViolationError(
                f"Envelope context {info.context!r} does not match expected {exp_bytes!r}"
            )

    # 4. Verify BOTH signatures (ML-DSA + classical if hybrid) BEFORE decapsulation
    try:
        sender.pq_object().verify(parsed.sig_pq, parsed.signed_body, context=_sig_pq_context(suite))
    except InvalidSignature as exc:
        raise AuthenticationError(f"{suite.pq_sig} signature verification failed") from exc
    _verify_classical(sender, parsed.sig_cl, parsed.signed_body)

    # 5. Decapsulate KEM(s) & re-derive key/nonce via NIST SP 800-227 §4.6.2 combiner
    ss_pq = recipient.pq_object().decapsulate(parsed.ct_pq)
    ss_cl = decapsulate_classical(recipient, parsed.ct_cl)
    aead_key, aead_nonce = derive_aead_key_and_nonce(
        suite=suite,
        ss_pq=ss_pq,
        ss_cl=ss_cl,
        pk_pq=recipient.public.pk_pq,
        ct_pq=parsed.ct_pq,
        pk_cl=recipient.public.pk_cl,
        ct_cl=parsed.ct_cl,
        sender_id=info.sender_id,
        recipient_id=info.recipient_id,
        header_hash=info.header_hash,
    )

    # 6. Full AEAD verify & decrypt (zero provisional plaintext release)
    try:
        plaintext = make_aead(suite, aead_key).decrypt(aead_nonce, parsed.ct_aead, info.header_hash)
    except InvalidTag as exc:
        raise DecryptionError("AEAD authentication failed (tampered ciphertext or KEM mismatch)") from exc

    verified_info = EnvelopeInfo(
        suite=info.suite,
        flags=info.flags,
        sender_id=info.sender_id,
        recipient_id=info.recipient_id,
        context=info.context,
        ct_pq_len=info.ct_pq_len,
        ct_cl_len=info.ct_cl_len,
        ct_aead_len=info.ct_aead_len,
        sig_pq_len=info.sig_pq_len,
        sig_cl_len=info.sig_cl_len,
        total_bytes=info.total_bytes,
        header_hash=info.header_hash,
        policy_decision=decision,
    )
    return plaintext, verified_info
