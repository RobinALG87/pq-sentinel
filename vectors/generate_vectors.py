"""Generate synthetic, reproducible pqenv v1 test vectors across all 3 suites.

Uses fixed synthetic seeds (NEVER real keys!) so any future implementation
(e.g., Rust or Go) can verify exact key IDs, wire framing, signature verification,
and decryption interoperability.

Key material is deterministic. Envelopes are not: KEM encapsulation and nonces are
random, so each run writes different, equally valid envelopes. The committed
`test_vectors_v1.json` is pinned; an existing file is only replaced with `--force`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, x25519

from pqenv import (
    EncryptionKeyPair,
    EncryptionPublicKey,
    PeerPolicy,
    SigningKeyPair,
    SigningPublicKey,
    SuiteId,
    open_envelope,
    seal_envelope,
)
from pqenv.keys import _dump_p384_private, _dump_p384_public, compute_key_id
from pqenv.suites import SUITE_BY_ID


def _det_bytes(label: bytes, length: int) -> bytes:
    out = b""
    ctr = 0
    while len(out) < length:
        out += hashlib.sha3_256(label + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    return out[:length]


def _make_det_enc_key(suite_id: SuiteId) -> EncryptionKeyPair:
    spec = SUITE_BY_ID[int(suite_id)]
    seed_pq = _det_bytes(f"pqenv-vec-enc-pq-{int(suite_id)}".encode(), spec.kem_pq_seed_len)
    pq_obj = (
        mlkem.MLKEM768PrivateKey.from_seed_bytes(seed_pq)
        if spec.pq_kem == "ML-KEM-768"
        else mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed_pq)
    )
    pk_pq = pq_obj.public_key().public_bytes_raw()

    if spec.classical_kem is None:
        sk_cl, pk_cl = b"", b""
    elif spec.classical_kem == "X25519":
        sk_cl = _det_bytes(f"pqenv-vec-enc-cl-{int(suite_id)}".encode(), 32)
        pk_cl = x25519.X25519PrivateKey.from_private_bytes(sk_cl).public_key().public_bytes_raw()
    else:
        raw_scalar = _det_bytes(f"pqenv-vec-enc-cl-{int(suite_id)}".encode(), 48)
        ec_priv = ec.derive_private_key(int.from_bytes(raw_scalar, "big"), ec.SECP384R1())
        sk_cl = _dump_p384_private(ec_priv)
        pk_cl = _dump_p384_public(ec_priv.public_key())

    key_id = compute_key_id(spec.suite_id, "encrypt", pk_pq, pk_cl)
    pub = EncryptionPublicKey(suite=spec, pk_pq=pk_pq, pk_cl=pk_cl, key_id=key_id)
    return EncryptionKeyPair(suite=spec, seed_pq=seed_pq, sk_cl=sk_cl, public=pub)


def _make_det_sign_key(suite_id: SuiteId) -> SigningKeyPair:
    spec = SUITE_BY_ID[int(suite_id)]
    seed_pq = _det_bytes(f"pqenv-vec-sign-pq-{int(suite_id)}".encode(), spec.sig_pq_seed_len)
    pq_obj = (
        mldsa.MLDSA65PrivateKey.from_seed_bytes(seed_pq)
        if spec.pq_sig == "ML-DSA-65"
        else mldsa.MLDSA87PrivateKey.from_seed_bytes(seed_pq)
    )
    pk_pq = pq_obj.public_key().public_bytes_raw()

    if spec.classical_sig is None:
        sk_cl, pk_cl = b"", b""
    elif spec.classical_sig == "Ed25519":
        sk_cl = _det_bytes(f"pqenv-vec-sign-cl-{int(suite_id)}".encode(), 32)
        pk_cl = ed25519.Ed25519PrivateKey.from_private_bytes(sk_cl).public_key().public_bytes_raw()
    else:
        raw_scalar = _det_bytes(f"pqenv-vec-sign-cl-{int(suite_id)}".encode(), 48)
        ec_priv = ec.derive_private_key(int.from_bytes(raw_scalar, "big"), ec.SECP384R1())
        sk_cl = _dump_p384_private(ec_priv)
        pk_cl = _dump_p384_public(ec_priv.public_key())

    key_id = compute_key_id(spec.suite_id, "sign", pk_pq, pk_cl)
    pub = SigningPublicKey(suite=spec, pk_pq=pk_pq, pk_cl=pk_cl, key_id=key_id)
    return SigningKeyPair(suite=spec, seed_pq=seed_pq, sk_cl=sk_cl, public=pub)


DEFAULT_OUTPUT = Path(__file__).resolve().parent / "test_vectors_v1.json"


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic pqenv v1 test vectors.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="output JSON file")
    parser.add_argument("--force", action="store_true", help="replace the output file if it exists")
    args = parser.parse_args()
    out_path: Path = args.output
    if out_path.exists() and not args.force:
        parser.error(f"{out_path} already exists; use --output for another file or --force to replace it")

    vectors = []
    plaintext = b"PQ Protocol Lab -- synthetic test vector v1"
    context = "pqenv/test-vector/v1"
    policy = PeerPolicy.default(policy_id="pqenv-test-vector-v1")

    for sid in (
        SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519,
        SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384,
        SuiteId.PQONLY_MLKEM1024_MLDSA87,
    ):
        sk = _make_det_sign_key(sid)
        ek = _make_det_enc_key(sid)
        env = seal_envelope(plaintext, sender=sk, recipient=ek.public, context=context, policy=policy)
        pt, info = open_envelope(env, recipient=ek, sender=sk.public, expected_context=context, policy=policy)
        assert pt == plaintext
        vectors.append(
            {
                "suite_id": int(sid),
                "suite_name": info.suite.name,
                "context": context,
                "plaintext_utf8": plaintext.decode("utf-8"),
                "sender_key": sk.to_dict(),
                "recipient_key": ek.to_dict(),
                "envelope_b64": base64.urlsafe_b64encode(env).decode("ascii"),
                "envelope_bytes": info.total_bytes,
                "overhead_bytes": info.overhead_bytes,
                "header_hash_hex": info.header_hash.hex(),
            }
        )

    out_path.write_text(
        json.dumps(
            {
                "format": "pqenv-test-vectors-v1",
                "warning": "SYNTHETIC TEST KEYS ONLY — NEVER USE IN PRODUCTION",
                "vectors": vectors,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"Wrote {len(vectors)} test vectors to {out_path}")


if __name__ == "__main__":
    main()
