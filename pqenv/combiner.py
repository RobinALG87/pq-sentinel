"""NIST SP 800-227 §4.6.2-compliant context-bound hybrid KEM combiner.

Security properties enforced by construction:
1. Approved FIPS 203 ML-KEM shared secret (`ss_pq`) is placed FIRST in IKM (`ss_pq || ss_cl`),
   aligning with NIST SP 800-227 §4.6.2 and FIPS 140-3 IG D.S.
2. Full length-prefixed binding of `(pk_pq, ct_pq, pk_cl, ct_cl, sender_id, recipient_id, header_hash)`
   in HKDF `info`, plus `salt = header_hash` (SHA3-256 of canonical header bytes).
   - Preserves IND-CCA2 / strongest-link hybrid security (addressing SP 800-227 §4.6.3).
   - Mitigates ML-KEM lack of MAL-BIND-K-PK / MAL-BIND-K-CT (Cremers et al. ePrint 2023/1933;
     Schmieg ePrint 2024/523).
   - Binds `sender_id` into key derivation to defeat surreptitious forwarding / outer re-signing.
   - Binds `suite_id` and `context` (via `header_hash`) to block cross-suite and cross-channel downgrade.
"""

from __future__ import annotations

import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .keys import wipe_bytes
from .suites import SuiteSpec

KDF_DOMAIN = b"pqenv-v1-kdf"
AEAD_KEY_LEN = 32
AEAD_NONCE_LEN = 12


def _lp(data: bytes) -> bytes:
    """4-byte big-endian length-prefixed framing for unambiguous KDF context encoding."""
    return struct.pack(">I", len(data)) + data


def derive_aead_key_and_nonce(
    *,
    suite: SuiteSpec,
    ss_pq: bytes,
    ss_cl: bytes,
    pk_pq: bytes,
    ct_pq: bytes,
    pk_cl: bytes,
    ct_cl: bytes,
    sender_id: bytes,
    recipient_id: bytes,
    header_hash: bytes,
) -> tuple[bytes, bytes]:
    """Derive a fresh 32-byte AEAD key and 12-byte deterministic nonce.

    Memory-hygiene note (best-effort only, by design): the
    `wipe_bytes` calls below only clear this function's local `bytearray`
    scratch copies. The inputs `ss_pq`/`ss_cl`, the `bytes(ikm_buf)` handed to
    HKDF, OpenSSL's internal copies and the returned key/nonce are immutable
    objects that Python cannot zeroize. No memory-zeroization guarantee is made.
    """
    if len(ss_pq) != 32:
        raise ValueError(f"Expected 32-byte ML-KEM shared secret, got {len(ss_pq)}")
    if suite.is_hybrid and not ss_cl:
        raise ValueError("Hybrid suite requires non-empty classical shared secret")
    if not suite.is_hybrid and ss_cl:
        raise ValueError("PQ-only suite must not receive classical shared secret")
    if len(sender_id) != 32 or len(recipient_id) != 32 or len(header_hash) != 32:
        raise ValueError("sender_id, recipient_id, and header_hash must each be 32 bytes")

    info = b"".join(
        [
            KDF_DOMAIN,
            struct.pack(">H", int(suite.suite_id)),
            _lp(pk_pq),
            _lp(ct_pq),
            _lp(pk_cl),
            _lp(ct_cl),
            sender_id,
            recipient_id,
            header_hash,
        ]
    )

    if suite.kdf_hash == "SHA3-256":
        hash_alg: hashes.HashAlgorithm = hashes.SHA3_256()
    elif suite.kdf_hash == "SHA3-384":
        hash_alg = hashes.SHA3_384()
    else:
        raise ValueError(f"Unsupported KDF hash algorithm: {suite.kdf_hash}")

    hkdf = HKDF(
        algorithm=hash_alg,
        length=AEAD_KEY_LEN + AEAD_NONCE_LEN,
        salt=header_hash,
        info=info,
    )
    ikm_buf = bytearray(len(ss_pq) + len(ss_cl))
    okm_buf = bytearray()
    try:
        ikm_buf[: len(ss_pq)] = ss_pq
        if ss_cl:
            ikm_buf[len(ss_pq) :] = ss_cl
        okm_buf = bytearray(hkdf.derive(bytes(ikm_buf)))
        return bytes(okm_buf[:AEAD_KEY_LEN]), bytes(okm_buf[AEAD_KEY_LEN:])
    finally:
        wipe_bytes(ikm_buf)
        wipe_bytes(okm_buf)
