"""Closed, versioned cryptographic suite registry for pqenv v1 & v2.

Zero a-la-carte algorithm mixing: every suite ID fixes the exact KEM, KDF combiner,
AEAD, signature algorithm(s), and exact binary lengths.
"""

from __future__ import annotations

# `get_suite` returns only registry instances (see `registry_suite`).

from dataclasses import dataclass
from enum import IntEnum


class SuiteId(IntEnum):
    """Versioned cryptographic suites (v1 + v2 algorithmic diversity)."""

    HYBRID_MLKEM768_X25519_MLDSA65_ED25519 = 0x0001
    HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384 = 0x0002
    PQONLY_MLKEM1024_MLDSA87 = 0x0003
    HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20 = 0x0004


@dataclass(frozen=True, slots=True)
class SuiteSpec:
    """Immutable cryptographic parameters for one registered suite."""

    suite_id: SuiteId
    name: str
    is_hybrid: bool
    pq_kem: str
    classical_kem: str | None
    pq_sig: str
    classical_sig: str | None
    kdf_hash: str
    aead: str
    signature_security_claim: str
    # Exact canonical byte sizes for strict bounded parsing
    kem_pq_seed_len: int
    kem_pq_pk_len: int
    kem_pq_ct_len: int
    kem_cl_sk_len: int
    kem_cl_pk_len: int
    kem_cl_ct_len: int
    sig_pq_seed_len: int
    sig_pq_pk_len: int
    sig_pq_len: int
    sig_cl_sk_len: int
    sig_cl_pk_len: int
    sig_cl_len: int


SUITE_0001 = SuiteSpec(
    suite_id=SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519,
    name="hybrid-mlkem768-x25519",
    is_hybrid=True,
    pq_kem="ML-KEM-768",
    classical_kem="X25519",
    pq_sig="ML-DSA-65",
    classical_sig="Ed25519",
    kdf_hash="SHA3-256",
    aead="AES-256-GCM",
    signature_security_claim="EUF-CMA hybrid (ML-DSA-65 + Ed25519); not quantum SUF-CMA per RFC 10073",
    kem_pq_seed_len=64,
    kem_pq_pk_len=1184,
    kem_pq_ct_len=1088,
    kem_cl_sk_len=32,
    kem_cl_pk_len=32,
    kem_cl_ct_len=32,
    sig_pq_seed_len=32,
    sig_pq_pk_len=1952,
    sig_pq_len=3309,
    sig_cl_sk_len=32,
    sig_cl_pk_len=32,
    sig_cl_len=64,
)

SUITE_0002 = SuiteSpec(
    suite_id=SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384,
    name="hybrid-mlkem1024-p384",
    is_hybrid=True,
    pq_kem="ML-KEM-1024",
    classical_kem="ECDH-P384",
    pq_sig="ML-DSA-87",
    classical_sig="ECDSA-P384",
    kdf_hash="SHA3-384",
    aead="AES-256-GCM",
    signature_security_claim="EUF-CMA hybrid (ML-DSA-87 + ECDSA-P384); not quantum SUF-CMA per RFC 10073",
    kem_pq_seed_len=64,
    kem_pq_pk_len=1568,
    kem_pq_ct_len=1568,
    kem_cl_sk_len=48,
    kem_cl_pk_len=97,  # Uncompressed SEC1 point (0x04 || X(48) || Y(48))
    kem_cl_ct_len=97,
    sig_pq_seed_len=32,
    sig_pq_pk_len=2592,
    sig_pq_len=4627,
    sig_cl_sk_len=48,
    sig_cl_pk_len=97,
    sig_cl_len=96,  # Fixed IEEE P1363 r(48) || s(48), no ASN.1 DER malleability
)

SUITE_0003 = SuiteSpec(
    suite_id=SuiteId.PQONLY_MLKEM1024_MLDSA87,
    name="pqonly-mlkem1024-cnsa2",
    is_hybrid=False,
    pq_kem="ML-KEM-1024",
    classical_kem=None,
    pq_sig="ML-DSA-87",
    classical_sig=None,
    kdf_hash="SHA3-384",
    aead="AES-256-GCM",
    signature_security_claim="Pure PQ ML-DSA-87 (FIPS 204 SUF-CMA; CNSA 2.0 agile profile)",
    kem_pq_seed_len=64,
    kem_pq_pk_len=1568,
    kem_pq_ct_len=1568,
    kem_cl_sk_len=0,
    kem_cl_pk_len=0,
    kem_cl_ct_len=0,
    sig_pq_seed_len=32,
    sig_pq_pk_len=2592,
    sig_pq_len=4627,
    sig_cl_sk_len=0,
    sig_cl_pk_len=0,
    sig_cl_len=0,
)

SUITE_0004 = SuiteSpec(
    suite_id=SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20,
    name="hybrid-mlkem1024-x448-chacha20",
    is_hybrid=True,
    pq_kem="ML-KEM-1024",
    classical_kem="X448",
    pq_sig="ML-DSA-87",
    classical_sig="Ed448",
    kdf_hash="SHA3-384",
    aead="ChaCha20-Poly1305",
    signature_security_claim="EUF-CMA hybrid (ML-DSA-87 + Ed448); ChaCha20-Poly1305 AEAD diversity",
    kem_pq_seed_len=64,
    kem_pq_pk_len=1568,
    kem_pq_ct_len=1568,
    kem_cl_sk_len=56,
    kem_cl_pk_len=56,
    kem_cl_ct_len=56,
    sig_pq_seed_len=32,
    sig_pq_pk_len=2592,
    sig_pq_len=4627,
    sig_cl_sk_len=57,
    sig_cl_pk_len=57,
    sig_cl_len=114,
)

SUITE_BY_ID: dict[int, SuiteSpec] = {
    int(SUITE_0001.suite_id): SUITE_0001,
    int(SUITE_0002.suite_id): SUITE_0002,
    int(SUITE_0003.suite_id): SUITE_0003,
    int(SUITE_0004.suite_id): SUITE_0004,
}

SUITE_BY_NAME: dict[str, SuiteSpec] = {
    SUITE_0001.name: SUITE_0001,
    SUITE_0002.name: SUITE_0002,
    SUITE_0003.name: SUITE_0003,
    SUITE_0004.name: SUITE_0004,
}


_HEX_DIGITS = frozenset("0123456789abcdef")
_DEC_DIGITS = frozenset("0123456789")


def registry_suite(spec: SuiteSpec) -> SuiteSpec:
    """Return the registry instance equal to `spec`, or raise `ValueError`.

    A `SuiteSpec` is only trusted when it is *exactly*
    (full dataclass equality) the registered spec for its `suite_id`. A forged or
    modified spec - e.g. `dataclasses.replace(SUITE_0001, is_hybrid=False, ...)` -
    would otherwise silently disable classical signature verification for a
    hybrid wire suite.
    """
    if not isinstance(spec, SuiteSpec):
        raise ValueError(f"Expected a SuiteSpec, got {type(spec).__name__}")
    registered = SUITE_BY_ID.get(int(spec.suite_id))
    if registered is None or registered != spec:
        raise ValueError(
            f"SuiteSpec for 0x{int(spec.suite_id):04x} is not the registered suite definition"
        )
    return registered


def get_suite(suite: int | str | SuiteId | SuiteSpec) -> SuiteSpec:
    """Resolve a suite by ID, name, enum, or a registry-equal SuiteSpec.

    Always returns the registry instance. Rejected with `ValueError`:
    non-registry `SuiteSpec` objects, `bool` (a Python `int` subclass), and text
    forms other than a registry name, ASCII decimal digits, or `0x` followed by
    1-4 ASCII hex digits (no Unicode digits, no `_` separators).
    """
    if isinstance(suite, SuiteSpec):
        return registry_suite(suite)
    if isinstance(suite, bool):
        raise ValueError(f"Unknown pqenv suite identifier: {suite!r}")
    if isinstance(suite, (int, SuiteId)):
        spec = SUITE_BY_ID.get(int(suite))
        if spec is None:
            raise ValueError(f"Unknown pqenv suite_id: 0x{int(suite):04x}")
        return spec
    if isinstance(suite, str):
        key = suite.strip().lower()
        if key in SUITE_BY_NAME:
            return SUITE_BY_NAME[key]
        if key.startswith("0x") and 1 <= len(key) - 2 <= 4 and set(key[2:]) <= _HEX_DIGITS:
            return get_suite(int(key[2:], 16))
        if 1 <= len(key) <= 5 and set(key) <= _DEC_DIGITS:
            return get_suite(int(key, 10))
    raise ValueError(f"Unknown pqenv suite identifier: {suite!r}")
