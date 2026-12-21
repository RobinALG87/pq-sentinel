# SPDX-License-Identifier: Apache-2.0
"""Adversarial & Hypothesis tests for pqenv v2 crypto (suite 0x0004), keystore, and PQEV2 streams.

Every seal/open/stream call passes an explicit synthetic PeerPolicy; vault passphrases
satisfy the seal-time passphrase policy.

Covers:
- Suite 0x0004 (ML-KEM-1024 + X448 + ML-DSA-87 + Ed448 + ChaCha20-Poly1305) PQEV1 roundtrips,
  cross-suite rejection, wrong-recipient rejection, classical/PQ signature stripping, and
  surreptitious-forwarding re-signing forgery.
- `wipe_bytes` in-place zeroization and immutable-bytes rejection.
- `keystore.py` Argon2id + AES-256-GCM vault roundtrips across all 4 suites for both encryption
  and signing keypairs, passphrase rotation, and AAD / ciphertext / metadata tamper tests.
- `stream.py` PQEV2 chunked authenticated streaming across all 4 suites, boundary sizes, expiry,
  clock skew, `archive_read` bypass, chunk reordering/duplication/deletion/tampering, attacker
  re-signing, zero provisional plaintext invariants, and Hypothesis byte-mutation fuzzing.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import struct
import tempfile
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from pqenv.envelope import (
    _parse_envelope,
    _sig_pq_context,
    _sign_classical,
    inspect_envelope,
    open_envelope,
    seal_envelope,
    sign_classical_message,
)
from pqenv.errors import (
    AdmissionError,
    AuthenticationError,
    DecryptionError,
    EnvelopeFormatError,
    KeystoreError,
    KeyValidationError,
    PolicyViolationError,
)
from pqenv.keys import (
    EncryptionKeyPair,
    SigningKeyPair,
    generate_encryption_keypair,
    generate_signing_keypair,
    wipe_bytes,
)
from pqenv.keystore import (
    change_vault_passphrase,
    load_key_from_vault,
    load_vault,
    save_vault,
    seal_key_to_vault,
)
from pqenv.policy import PeerPolicy
from pqenv.stream import (
    _parse_stream_header,
    _scan_stream_after_header,
    _stream_sig_context,
    _stream_sig_message,
    inspect_stream,
    open_stream,
    seal_stream,
)
from pqenv.suites import SuiteId

ALL_SUITES: tuple[SuiteId, ...] = (
    SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519,
    SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384,
    SuiteId.PQONLY_MLKEM1024_MLDSA87,
    SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20,
)

SUITE_0004 = SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20


def _policy(policy_id: str, *, required_context: str | None = None) -> PeerPolicy:
    """Explicit synthetic PeerPolicy for D1 fail-closed compliance."""
    return PeerPolicy.default(policy_id, required_context=required_context)


def _assert_no_plaintext_or_tmp(out_path: Path) -> None:
    """Assert zero provisional plaintext was published and no `.pqtmp` sibling remains."""
    assert not out_path.exists(), f"Provisional plaintext file leaked at {out_path}"
    leftovers = list(out_path.parent.glob("*.pqtmp"))
    assert leftovers == [], f"Leftover temp files found: {leftovers}"


def _flip_b64_byte(b64_text: str, index: int = 0) -> str:
    raw = bytearray(base64.urlsafe_b64decode(b64_text.encode("ascii")))
    raw[index] ^= 0x01
    return base64.urlsafe_b64encode(bytes(raw)).decode("ascii")


def _extract_stream_parts(
    stream_path: Path,
) -> tuple[bytes, list[bytes], bytes, bytes]:
    """Return `(header_bytes, list_of_raw_chunk_records, sig_pq, sig_cl)` for a valid PQEV2 file."""
    with stream_path.open("rb") as f:
        header = _parse_stream_header(f)
        scanned = _scan_stream_after_header(f, header)
        f.seek(header.chunks_offset)
        records: list[bytes] = []
        for _ in range(scanned.chunk_count):
            hdr = f.read(9)
            _, _, ct_len = struct.unpack(">IBI", hdr)
            ct = f.read(ct_len)
            records.append(hdr + ct)
    return header.header_bytes, records, scanned.sig_pq, scanned.sig_cl


def _rebuild_stream(
    header_bytes: bytes,
    records: list[bytes],
    *,
    signer: SigningKeyPair | None = None,
    sig_pq: bytes | None = None,
    sig_cl: bytes | None = None,
) -> bytes:
    """Assemble raw PQEV2 bytes, optionally re-signing `body_digest` with `signer`."""
    if signer is not None:
        hasher = hashlib.sha3_256()
        hasher.update(header_bytes)
        hasher.update(struct.pack(">I", len(records)))
        for rec in records:
            hasher.update(rec)
        body_digest = hasher.digest()
        sig_pq = signer.pq_object().sign(body_digest, context=_stream_sig_context(signer.suite))
        sig_cl = sign_classical_message(signer, _stream_sig_message(signer.suite, body_digest))
    assert sig_pq is not None and sig_cl is not None
    return b"".join(
        [
            header_bytes,
            *records,
            struct.pack(">H", len(sig_pq)),
            sig_pq,
            struct.pack(">H", len(sig_cl)),
            sig_cl,
        ]
    )


# ---------------------------------------------------------------------------
# 1. Suite 0x0004 (ML-KEM-1024 + X448 + ML-DSA-87 + Ed448 + ChaCha20-Poly1305)
# ---------------------------------------------------------------------------


def test_suite_0004_pqev1_roundtrip_and_key_sizes() -> None:
    alice = generate_signing_keypair(SUITE_0004)
    bob = generate_encryption_keypair(SUITE_0004)
    policy = _policy("suite-0004-roundtrip")

    assert len(bob.seed_pq) == 64
    assert len(bob.sk_cl) == 56
    assert len(bob.public.pk_cl) == 56
    assert len(alice.seed_pq) == 32
    assert len(alice.sk_cl) == 57
    assert len(alice.public.pk_cl) == 57

    # Key dict roundtrip for suite 0x0004
    assert SigningKeyPair.from_dict(alice.to_dict()) == alice
    assert EncryptionKeyPair.from_dict(bob.to_dict()) == bob

    for payload in (b"", b"chacha20-x448-ed448", b"\xab\xcd" * 2048):
        env = seal_envelope(payload, sender=alice, recipient=bob.public, context="diversity/s4", policy=policy)
        info = inspect_envelope(env)
        assert info.suite.suite_id == SUITE_0004
        assert info.suite.aead == "ChaCha20-Poly1305"
        assert info.ct_pq_len == 1568
        assert info.ct_cl_len == 56
        assert info.sig_pq_len == 4627
        assert info.sig_cl_len == 114
        assert info.plaintext_len == len(payload)
        assert info.context == b"diversity/s4"

        pt, verified = open_envelope(
            env,
            recipient=bob,
            sender=alice.public,
            expected_context="diversity/s4",
            policy=policy,
        )
        assert pt == payload
        assert verified.sender_id == alice.key_id
        assert verified.recipient_id == bob.key_id


def test_suite_0004_cross_suite_and_wrong_recipient_rejected() -> None:
    alice_4 = generate_signing_keypair(SUITE_0004)
    bob_4 = generate_encryption_keypair(SUITE_0004)
    charlie_4 = generate_encryption_keypair(SUITE_0004)
    bob_1 = generate_encryption_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
    alice_1 = generate_signing_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
    policy = _policy("suite-0004-cross")

    with pytest.raises(KeyValidationError, match="Suite mismatch"):
        seal_envelope(b"cross", sender=alice_4, recipient=bob_1.public, policy=policy)

    env = seal_envelope(b"for-bob-only", sender=alice_4, recipient=bob_4.public, context="ops", policy=policy)

    with pytest.raises(KeyValidationError, match="Suite mismatch"):
        open_envelope(env, recipient=bob_1, sender=alice_4.public, policy=policy)

    with pytest.raises(KeyValidationError, match="Suite mismatch"):
        open_envelope(env, recipient=bob_4, sender=alice_1.public, policy=policy)

    with pytest.raises(AuthenticationError, match="recipient_id"):
        open_envelope(env, recipient=charlie_4, sender=alice_4.public, policy=policy)


def test_suite_0004_signature_stripping_and_attacker_resign_forgery() -> None:
    alice = generate_signing_keypair(SUITE_0004)
    mallory = generate_signing_keypair(SUITE_0004)
    bob = generate_encryption_keypair(SUITE_0004)
    policy = _policy("suite-0004-sigstrip")

    env = seal_envelope(b"wire-transfer-999", sender=alice, recipient=bob.public, context="pay", policy=policy)
    parsed = _parse_envelope(env)

    sig_pq_start = len(parsed.signed_body) + 2
    sig_cl_start = sig_pq_start + parsed.info.sig_pq_len + 2

    # 1. Corrupt ML-DSA-87 signature only (classical Ed448 remains valid)
    bad_pq = bytearray(env)
    bad_pq[sig_pq_start + 7] ^= 0x01
    with pytest.raises(AuthenticationError, match="ML-DSA"):
        open_envelope(bytes(bad_pq), recipient=bob, sender=alice.public, policy=policy)

    # 2. Corrupt Ed448 signature only (PQ ML-DSA-87 remains valid)
    bad_cl = bytearray(env)
    bad_cl[sig_cl_start + 7] ^= 0x01
    with pytest.raises(AuthenticationError, match="Ed448"):
        open_envelope(bytes(bad_cl), recipient=bob, sender=alice.public, policy=policy)

    # 3. Mallory re-signs Alice's exact signed_body without rewriting sender_id
    m_sig_pq = mallory.pq_object().sign(parsed.signed_body, context=_sig_pq_context(parsed.info.suite))
    m_sig_cl = _sign_classical(mallory, parsed.signed_body)
    forged_same_id = (
        parsed.signed_body
        + struct.pack(">H", len(m_sig_pq))
        + m_sig_pq
        + struct.pack(">H", len(m_sig_cl))
        + m_sig_cl
    )
    with pytest.raises(AuthenticationError):
        open_envelope(forged_same_id, recipient=bob, sender=alice.public, policy=policy)
    with pytest.raises(AuthenticationError, match="sender_id"):
        open_envelope(forged_same_id, recipient=bob, sender=mallory.public, policy=policy)

    # 4. Mallory rewrites sender_id to Mallory and signs cleanly -> KDF + AAD mismatch fails ChaCha20-Poly1305
    rewritten_body = parsed.signed_body[:10] + mallory.key_id + parsed.signed_body[42:]
    m_sig_pq2 = mallory.pq_object().sign(rewritten_body, context=_sig_pq_context(parsed.info.suite))
    m_sig_cl2 = _sign_classical(mallory, rewritten_body)
    forged_swap_id = (
        rewritten_body
        + struct.pack(">H", len(m_sig_pq2))
        + m_sig_pq2
        + struct.pack(">H", len(m_sig_cl2))
        + m_sig_cl2
    )
    with pytest.raises(DecryptionError, match="AEAD"):
        open_envelope(forged_swap_id, recipient=bob, sender=mallory.public, policy=policy)


# ---------------------------------------------------------------------------
# 2. wipe_bytes
# ---------------------------------------------------------------------------


def test_wipe_bytes_zeros_bytearray_and_rejects_immutable_bytes() -> None:
    secret = bytearray(b"\xde\xad\xbe\xef" * 8)
    original_id = id(secret)
    wipe_bytes(secret)
    assert id(secret) == original_id
    assert secret == bytearray(32)

    empty = bytearray()
    wipe_bytes(empty)
    assert empty == bytearray()

    immutable: Any = b"immutable-secret"
    with pytest.raises(TypeError, match="bytearray"):
        wipe_bytes(immutable)


# ---------------------------------------------------------------------------
# 3. keystore.py (Argon2id + AES-256-GCM vault)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_keystore_roundtrip_all_suites_encrypt_and_sign(suite_id: SuiteId) -> None:
    enc_kp = generate_encryption_keypair(suite_id)
    sig_kp = generate_signing_keypair(suite_id)

    # Passphrases must satisfy the seal-time policy (>=12 chars, not blocklisted).
    enc_vault = seal_key_to_vault(enc_kp, "correct-horse-battery-staple")
    loaded_enc = load_key_from_vault(enc_vault, "correct-horse-battery-staple")
    assert isinstance(loaded_enc, EncryptionKeyPair)
    assert loaded_enc == enc_kp

    # Also exercise bytes passphrase path
    sig_vault = seal_key_to_vault(sig_kp, b"bytes-passphrase-!@#")
    loaded_sig = load_key_from_vault(sig_vault, b"bytes-passphrase-!@#")
    assert isinstance(loaded_sig, SigningKeyPair)
    assert loaded_sig == sig_kp


def test_keystore_save_load_and_change_passphrase(tmp_path: Path) -> None:
    kp = generate_signing_keypair(SUITE_0004)
    vault_path = tmp_path / "alice.sign.key.pqk"

    save_vault(kp, vault_path, "old-passphrase")
    assert vault_path.exists()
    assert list(tmp_path.glob("*.pqktmp")) == []
    before_json = json.loads(vault_path.read_text(encoding="utf-8"))

    reloaded = load_vault(vault_path, "old-passphrase")
    assert reloaded == kp

    change_vault_passphrase(vault_path, "old-passphrase", "new-stronger-passphrase")
    assert list(tmp_path.glob("*.pqktmp")) == []
    after_json = json.loads(vault_path.read_text(encoding="utf-8"))

    # Fresh salt and nonce MUST be generated on passphrase rotation
    assert after_json["kdf"]["salt"] != before_json["kdf"]["salt"]
    assert after_json["cipher"]["nonce"] != before_json["cipher"]["nonce"]

    with pytest.raises(KeystoreError):
        load_vault(vault_path, "old-passphrase")

    reloaded_new = load_vault(vault_path, "new-stronger-passphrase")
    assert reloaded_new == kp


def test_keystore_negative_tampering_and_malformed_inputs(tmp_path: Path) -> None:
    kp = generate_encryption_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
    pw = "vault-secret-passphrase"
    vault = seal_key_to_vault(kp, pw)

    # Wrong passphrase
    with pytest.raises(KeystoreError):
        load_key_from_vault(vault, "wrong-passphrase")

    # Flipped ciphertext body byte
    bad_ct = copy.deepcopy(vault)
    bad_ct["ciphertext"] = _flip_b64_byte(bad_ct["ciphertext"], 0)
    with pytest.raises(KeystoreError):
        load_key_from_vault(bad_ct, pw)

    # Flipped GCM authentication tag byte (last byte)
    bad_tag = copy.deepcopy(vault)
    bad_tag["ciphertext"] = _flip_b64_byte(bad_tag["ciphertext"], -1)
    with pytest.raises(KeystoreError):
        load_key_from_vault(bad_tag, pw)

    # Flipped nonce byte
    bad_nonce = copy.deepcopy(vault)
    bad_nonce["cipher"]["nonce"] = _flip_b64_byte(bad_nonce["cipher"]["nonce"], 0)
    with pytest.raises(KeystoreError):
        load_key_from_vault(bad_nonce, pw)

    # Flipped salt byte
    bad_salt = copy.deepcopy(vault)
    bad_salt["kdf"]["salt"] = _flip_b64_byte(bad_salt["kdf"]["salt"], 0)
    with pytest.raises(KeystoreError):
        load_key_from_vault(bad_salt, pw)

    # Tampered outer key_id (valid 64-char hex -> AAD mismatch)
    bad_kid = copy.deepcopy(vault)
    flipped_char = "1" if vault["key_id"][0] == "0" else "0"
    bad_kid["key_id"] = flipped_char + vault["key_id"][1:]
    with pytest.raises(KeystoreError):
        load_key_from_vault(bad_kid, pw)

    # Tampered outer suite_id (valid different suite -> AAD mismatch)
    bad_suite = copy.deepcopy(vault)
    bad_suite["suite_id"] = int(SUITE_0004)
    with pytest.raises(KeystoreError):
        load_key_from_vault(bad_suite, pw)

    # Tampered outer role ("encrypt" -> "sign" -> AAD mismatch)
    bad_role = copy.deepcopy(vault)
    bad_role["role"] = "sign"
    with pytest.raises(KeystoreError):
        load_key_from_vault(bad_role, pw)

    # Tampered outer pk_pq (detected against decrypted keypair)
    bad_pk_pq = copy.deepcopy(vault)
    bad_pk_pq["pk_pq"] = _flip_b64_byte(bad_pk_pq["pk_pq"], 0)
    with pytest.raises(KeystoreError, match="pk_pq"):
        load_key_from_vault(bad_pk_pq, pw)

    # Tampered outer pk_cl (detected against decrypted keypair)
    bad_pk_cl = copy.deepcopy(vault)
    bad_pk_cl["pk_cl"] = _flip_b64_byte(bad_pk_cl["pk_cl"], 0)
    with pytest.raises(KeystoreError, match="pk_cl"):
        load_key_from_vault(bad_pk_cl, pw)

    # Bad salt length on seal
    with pytest.raises(KeystoreError, match="salt"):
        seal_key_to_vault(kp, pw, salt=b"short")

    # Malformed JSON file on load_vault
    bad_json_path = tmp_path / "corrupt.key.pqk"
    bad_json_path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(KeystoreError):
        load_vault(bad_json_path, pw)

    # Non-object JSON
    list_json_path = tmp_path / "list.key.pqk"
    list_json_path.write_text("[]", encoding="utf-8")
    with pytest.raises(KeystoreError):
        load_vault(list_json_path, pw)


# ---------------------------------------------------------------------------
# 4. stream.py (PQEV2 chunked authenticated streaming)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suite_id", ALL_SUITES)
@pytest.mark.parametrize(
    ("payload_len", "expected_chunks"),
    [
        (0, 1),
        (4096, 1),
        (4096 * 3 + 123, 4),
    ],
)
def test_pqev2_stream_roundtrip_all_suites_and_boundaries(
    suite_id: SuiteId,
    payload_len: int,
    expected_chunks: int,
    tmp_path: Path,
) -> None:
    alice = generate_signing_keypair(suite_id)
    bob = generate_encryption_keypair(suite_id)
    policy = _policy(f"stream-roundtrip-{int(suite_id):04x}")

    payload = bytes((i * 37) % 251 for i in range(payload_len))
    src = tmp_path / "input.bin"
    sealed = tmp_path / "sealed.pqev2"
    opened = tmp_path / "opened.bin"
    src.write_bytes(payload)

    msg_id = b"\x11\x22\x33\x44" * 4
    seal_info = seal_stream(
        src,
        sealed,
        sender=alice,
        recipient=bob.public,
        context="stream/test",
        msg_id=msg_id,
        issued_at=1_700_000_000,
        expires_at=1_700_003_600,
        chunk_size=4096,
        policy=policy,
    )
    assert seal_info.chunk_count == expected_chunks
    assert seal_info.plaintext_len == payload_len
    assert seal_info.msg_id == msg_id

    # Inspect without keys
    inspected = inspect_stream(sealed)
    assert inspected.suite.suite_id == suite_id
    assert inspected.chunk_count == expected_chunks
    assert inspected.plaintext_len == payload_len
    assert inspected.msg_id == msg_id
    assert inspected.context == b"stream/test"
    assert inspected.body_digest == seal_info.body_digest
    assert inspected.header_hash == seal_info.header_hash

    open_info = open_stream(
        sealed,
        opened,
        recipient=bob,
        sender=alice.public,
        expected_context="stream/test",
        now_utc=1_700_000_100,
        policy=policy,
    )
    assert opened.read_bytes() == payload
    assert open_info.body_digest == seal_info.body_digest
    assert list(tmp_path.glob("*.pqtmp")) == []


def test_pqev2_stream_expiry_clock_skew_and_archive_read_bypass(tmp_path: Path) -> None:
    suite = SUITE_0004
    alice = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    policy = _policy("stream-expiry", required_context="timed")

    src = tmp_path / "doc.bin"
    sealed = tmp_path / "doc.pqev2"
    src.write_bytes(b"time-bounded-secret" * 300)

    issued = 1_700_000_000
    expires = 1_700_001_000
    seal_stream(
        src,
        sealed,
        sender=alice,
        recipient=bob.public,
        context="timed",
        issued_at=issued,
        expires_at=expires,
        chunk_size=4096,
        policy=policy,
    )

    # Future issued_at beyond max_clock_skew -> AdmissionError, zero plaintext
    out_future = tmp_path / "future.bin"
    with pytest.raises(AdmissionError, match="future"):
        open_stream(
            sealed,
            out_future,
            recipient=bob,
            sender=alice.public,
            now_utc=issued - 301,
            max_clock_skew=300,
            policy=policy,
        )
    _assert_no_plaintext_or_tmp(out_future)

    # Exactly at expiry + skew boundary succeeds
    out_edge = tmp_path / "edge.bin"
    open_stream(
        sealed,
        out_edge,
        recipient=bob,
        sender=alice.public,
        now_utc=expires + 300,
        max_clock_skew=300,
        policy=policy,
    )
    assert out_edge.read_bytes() == src.read_bytes()

    # 1 second past expiry + skew -> AdmissionError, zero plaintext
    out_expired = tmp_path / "expired.bin"
    with pytest.raises(AdmissionError, match="expired"):
        open_stream(
            sealed,
            out_expired,
            recipient=bob,
            sender=alice.public,
            now_utc=expires + 301,
            max_clock_skew=300,
            policy=policy,
        )
    _assert_no_plaintext_or_tmp(out_expired)

    # Explicit archive_read=True bypasses expiry and allows retired suite when permitted
    policy_retired = PeerPolicy.default("arch", required_context="timed").retire_suite(
        suite, allow_archive_read=True
    )
    out_live_retired = tmp_path / "live_retired.bin"
    with pytest.raises(PolicyViolationError, match="retired"):
        open_stream(
            sealed,
            out_live_retired,
            recipient=bob,
            sender=alice.public,
            policy=policy_retired,
            now_utc=issued + 10,
        )
    _assert_no_plaintext_or_tmp(out_live_retired)

    out_archive = tmp_path / "archive.bin"
    arch_info = open_stream(
        sealed,
        out_archive,
        recipient=bob,
        sender=alice.public,
        policy=policy_retired,
        archive_read=True,
        now_utc=expires + 100_000,
    )
    assert out_archive.read_bytes() == src.read_bytes()
    assert arch_info.policy_decision is not None
    assert arch_info.policy_decision.mode == "archive_read"


def test_pqev2_stream_adversarial_mutations_and_zero_provisional_plaintext(tmp_path: Path) -> None:
    suite = SUITE_0004
    alice = generate_signing_keypair(suite)
    mallory = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    policy = _policy("stream-adversarial")

    src = tmp_path / "multi.bin"
    sealed = tmp_path / "multi.pqev2"
    src.write_bytes(b"A" * 4096 + b"B" * 4096 + b"C" * 4096 + b"D" * 123)

    seal_stream(
        src,
        sealed,
        sender=alice,
        recipient=bob.public,
        context="adv-stream",
        issued_at=1_700_000_000,
        chunk_size=4096,
        policy=policy,
    )
    raw_valid = sealed.read_bytes()
    header_bytes, records, sig_pq, sig_cl = _extract_stream_parts(sealed)
    assert len(records) == 4

    # 1. Trailing garbage bytes
    trailing_path = tmp_path / "trailing.pqev2"
    trailing_path.write_bytes(raw_valid + b"\x00")
    out_trailing = tmp_path / "out_trailing.bin"
    with pytest.raises(EnvelopeFormatError, match="Trailing"):
        open_stream(trailing_path, out_trailing, recipient=bob, sender=alice.public, now_utc=1_700_000_010, policy=policy)
    _assert_no_plaintext_or_tmp(out_trailing)

    # 2. Middle chunk reordered (swap chunk 1 and chunk 2)
    reordered_path = tmp_path / "reordered.pqev2"
    reordered_path.write_bytes(
        _rebuild_stream(header_bytes, [records[0], records[2], records[1], records[3]], sig_pq=sig_pq, sig_cl=sig_cl)
    )
    out_reordered = tmp_path / "out_reordered.bin"
    with pytest.raises(EnvelopeFormatError, match="Non-sequential"):
        open_stream(reordered_path, out_reordered, recipient=bob, sender=alice.public, now_utc=1_700_000_010, policy=policy)
    _assert_no_plaintext_or_tmp(out_reordered)

    # 3. Middle chunk duplicated
    dup_path = tmp_path / "dup.pqev2"
    dup_path.write_bytes(
        _rebuild_stream(
            header_bytes,
            [records[0], records[1], records[1], records[2], records[3]],
            sig_pq=sig_pq,
            sig_cl=sig_cl,
        )
    )
    out_dup = tmp_path / "out_dup.bin"
    with pytest.raises(EnvelopeFormatError, match="Non-sequential"):
        open_stream(dup_path, out_dup, recipient=bob, sender=alice.public, now_utc=1_700_000_010, policy=policy)
    _assert_no_plaintext_or_tmp(out_dup)

    # 4. Middle chunk deleted
    del_path = tmp_path / "deleted.pqev2"
    del_path.write_bytes(
        _rebuild_stream(header_bytes, [records[0], records[2], records[3]], sig_pq=sig_pq, sig_cl=sig_cl)
    )
    out_del = tmp_path / "out_del.bin"
    with pytest.raises(EnvelopeFormatError, match="Non-sequential"):
        open_stream(del_path, out_del, recipient=bob, sender=alice.public, now_utc=1_700_000_010, policy=policy)
    _assert_no_plaintext_or_tmp(out_del)

    # 5. Middle chunk ciphertext flipped (fails signature BEFORE decapsulation)
    flipped_rec = bytearray(records[1])
    flipped_rec[20] ^= 0x80
    flip_path = tmp_path / "flipped.pqev2"
    flip_path.write_bytes(
        _rebuild_stream(
            header_bytes,
            [records[0], bytes(flipped_rec), records[2], records[3]],
            sig_pq=sig_pq,
            sig_cl=sig_cl,
        )
    )
    out_flip = tmp_path / "out_flip.bin"
    with pytest.raises(AuthenticationError):
        open_stream(flip_path, out_flip, recipient=bob, sender=alice.public, now_utc=1_700_000_010, policy=policy)
    _assert_no_plaintext_or_tmp(out_flip)

    # 6. Compromised signer re-signs after flipping chunk 1 -> chunk 0 decrypts to .pqtmp,
    #    chunk 1 fails AEAD -> .pqtmp MUST be securely wiped/unlinked and out_path NOT created!
    resigned_flip_path = tmp_path / "resigned_flip.pqev2"
    resigned_flip_path.write_bytes(
        _rebuild_stream(
            header_bytes,
            [records[0], bytes(flipped_rec), records[2], records[3]],
            signer=alice,
        )
    )
    out_resigned_flip = tmp_path / "out_resigned_flip.bin"
    with pytest.raises(DecryptionError, match="chunk 1"):
        open_stream(
            resigned_flip_path,
            out_resigned_flip,
            recipient=bob,
            sender=alice.public,
            now_utc=1_700_000_010,
            policy=policy,
        )
    _assert_no_plaintext_or_tmp(out_resigned_flip)

    # 7. Attacker re-signs with wrong identity (keeping Alice's sender_id) -> fails signature BEFORE decapsulation
    mallory_forged_path = tmp_path / "mallory_forged.pqev2"
    mallory_forged_path.write_bytes(_rebuild_stream(header_bytes, records, signer=mallory))
    out_m1 = tmp_path / "out_m1.bin"
    with pytest.raises(AuthenticationError):
        open_stream(mallory_forged_path, out_m1, recipient=bob, sender=alice.public, now_utc=1_700_000_010, policy=policy)
    _assert_no_plaintext_or_tmp(out_m1)

    out_m2 = tmp_path / "out_m2.bin"
    with pytest.raises(AuthenticationError, match="sender_id"):
        open_stream(mallory_forged_path, out_m2, recipient=bob, sender=mallory.public, now_utc=1_700_000_010, policy=policy)
    _assert_no_plaintext_or_tmp(out_m2)

    # 8. Attacker swaps sender_id in header to Mallory and produces valid signatures -> fails AEAD (header_hash + sender_id bound)
    swapped_header = header_bytes[:10] + mallory.key_id + header_bytes[42:]
    mallory_swapped_path = tmp_path / "mallory_swapped.pqev2"
    mallory_swapped_path.write_bytes(_rebuild_stream(swapped_header, records, signer=mallory))
    out_m3 = tmp_path / "out_m3.bin"
    with pytest.raises(DecryptionError, match="AEAD"):
        open_stream(mallory_swapped_path, out_m3, recipient=bob, sender=mallory.public, now_utc=1_700_000_010, policy=policy)
    _assert_no_plaintext_or_tmp(out_m3)


# Pre-built valid PQEV2 fixture for fast Hypothesis byte-mutation fuzzing
def _build_fuzz_stream_fixture() -> tuple[SigningKeyPair, EncryptionKeyPair, bytes, PeerPolicy]:
    suite = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
    alice = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    policy = _policy("fuzz-stream")
    with tempfile.TemporaryDirectory(prefix="pqev2_fuzz_seed_") as td:
        src = Path(td) / "seed.bin"
        dst = Path(td) / "seed.pqev2"
        src.write_bytes(b"hypothesis-stream-block-" * 200)  # 4800 bytes -> 2 chunks at chunk_size=4096
        seal_stream(
            src,
            dst,
            sender=alice,
            recipient=bob.public,
            context="fuzz",
            issued_at=1_700_000_000,
            expires_at=1_700_010_000,
            chunk_size=4096,
            policy=policy,
        )
        raw = dst.read_bytes()
    return alice, bob, raw, policy


_FUZZ_ALICE, _FUZZ_BOB, _FUZZ_VALID_STREAM, _FUZZ_POLICY = _build_fuzz_stream_fixture()
_EXPECTED_MUTATION_ERRORS = (
    EnvelopeFormatError,
    AuthenticationError,
    DecryptionError,
    PolicyViolationError,
    AdmissionError,
    KeyValidationError,
)


@settings(max_examples=40, deadline=None)
@given(
    mode=st.sampled_from(["flip", "truncate", "append"]),
    offset=st.integers(min_value=0, max_value=len(_FUZZ_VALID_STREAM) - 1),
    xor_mask=st.integers(min_value=1, max_value=255),
    extra=st.binary(min_size=1, max_size=16),
)
def test_hypothesis_pqev2_stream_mutation_never_leaks_plaintext(
    mode: str,
    offset: int,
    xor_mask: int,
    extra: bytes,
) -> None:
    if mode == "flip":
        mutated = bytearray(_FUZZ_VALID_STREAM)
        mutated[offset] ^= xor_mask
        payload = bytes(mutated)
    elif mode == "truncate":
        payload = _FUZZ_VALID_STREAM[:offset]
    else:
        payload = _FUZZ_VALID_STREAM + extra

    with tempfile.TemporaryDirectory(prefix="pqev2_fuzz_case_") as td:
        in_p = Path(td) / "mutated.pqev2"
        out_p = Path(td) / "decrypted.bin"
        in_p.write_bytes(payload)

        with pytest.raises(_EXPECTED_MUTATION_ERRORS):
            open_stream(
                in_p,
                out_p,
                recipient=_FUZZ_BOB,
                sender=_FUZZ_ALICE.public,
                expected_context="fuzz",
                now_utc=1_700_000_100,
                policy=_FUZZ_POLICY,
            )
        _assert_no_plaintext_or_tmp(out_p)
