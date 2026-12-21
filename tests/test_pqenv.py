# SPDX-License-Identifier: Apache-2.0
"""Adversarial & functional test suite for pqenv v1.

Covers all 3 registered suites (0x0001, 0x0002, 0x0003), seed-only key discipline,
NIST SP 800-227 §4.6.2 combiner binding, Encrypt-then-Sign anti-surreptitious-forwarding,
hybrid signature stripping, suite-retirement vs archive_read, key revocation, and strict framing.

Every seal/open call passes an explicit synthetic PeerPolicy; the CLI test supplies the
required --policy flag.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from pqenv import (
    AuthenticationError,
    DecryptionError,
    EncryptionKeyPair,
    EncryptionPublicKey,
    EnvelopeFormatError,
    KeyValidationError,
    PeerPolicy,
    PolicyViolationError,
    SigningKeyPair,
    SigningPublicKey,
    SuiteId,
    generate_encryption_keypair,
    generate_signing_keypair,
    inspect_envelope,
    open_envelope,
    seal_envelope,
)
from pqenv.cli import main as cli_main
from pqenv.envelope import _parse_envelope, _sig_pq_context, _sign_classical

ALL_SUITES = [
    SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519,
    SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384,
    SuiteId.PQONLY_MLKEM1024_MLDSA87,
]


def _policy(policy_id: str, *, required_context: str | None = None) -> PeerPolicy:
    """Explicit synthetic PeerPolicy for D1 fail-closed compliance."""
    return PeerPolicy.default(policy_id, required_context=required_context)


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_roundtrip_all_suites_and_empty_payload(suite_id: SuiteId) -> None:
    alice = generate_signing_keypair(suite_id)
    bob = generate_encryption_keypair(suite_id)
    policy = _policy("roundtrip-policy")

    for payload in (b"", b"ORDER-42", b"\x00\xff" * 4096):
        env = seal_envelope(
            payload, sender=alice, recipient=bob.public, context="orders/prod", policy=policy
        )
        info = inspect_envelope(env)
        assert info.suite.suite_id == suite_id
        assert info.plaintext_len == len(payload)
        assert info.context == b"orders/prod"

        pt, verified = open_envelope(
            env,
            recipient=bob,
            sender=alice.public,
            expected_context="orders/prod",
            policy=policy,
        )
        assert pt == payload
        assert verified.sender_id == alice.key_id
        assert verified.recipient_id == bob.key_id


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_key_serialization_roundtrip_and_seed_only_enforcement(
    suite_id: SuiteId, tmp_path: Path
) -> None:
    alice = generate_signing_keypair(suite_id)
    bob = generate_encryption_keypair(suite_id)
    policy = _policy("key-ser-roundtrip")

    # Verify exact seed lengths (64-byte FIPS 203 ML-KEM, 32-byte FIPS 204 ML-DSA)
    assert len(bob.seed_pq) == 64
    assert len(alice.seed_pq) == 32

    alice_priv_p = tmp_path / "alice.sign.key.json"
    alice_pub_p = tmp_path / "alice.sign.pub.json"
    bob_priv_p = tmp_path / "bob.enc.key.json"
    bob_pub_p = tmp_path / "bob.enc.pub.json"

    alice.save(alice_priv_p)
    alice.public.save(alice_pub_p)
    bob.save(bob_priv_p)
    bob.public.save(bob_pub_p)

    alice_reloaded = SigningKeyPair.load(alice_priv_p)
    alice_pub_reloaded = SigningPublicKey.load(alice_pub_p)
    bob_reloaded = EncryptionKeyPair.load(bob_priv_p)
    bob_pub_reloaded = EncryptionPublicKey.load(bob_pub_p)

    env = seal_envelope(
        b"seed-roundtrip", sender=alice_reloaded, recipient=bob_pub_reloaded, policy=policy
    )
    pt, _ = open_envelope(env, recipient=bob_reloaded, sender=alice_pub_reloaded, policy=policy)
    assert pt == b"seed-roundtrip"

    # Reject malformed expanded ML-KEM decapsulation key (e.g. 2400 bytes instead of 64-byte seed)
    bad_bob_dict = bob.to_dict()
    import base64

    bad_bob_dict["seed_pq"] = base64.urlsafe_b64encode(b"\x42" * 2400).decode("ascii")
    with pytest.raises(KeyValidationError, match="seed"):
        EncryptionKeyPair.from_dict(bad_bob_dict)

    # Reject role confusion (loading an encrypt key as a signing key)
    with pytest.raises(KeyValidationError):
        SigningKeyPair.from_dict(bob.to_dict())
    with pytest.raises(KeyValidationError):
        EncryptionPublicKey.from_dict(alice.public.to_dict())


def test_cross_suite_key_reuse_rejected() -> None:
    alice_1 = generate_signing_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
    bob_2 = generate_encryption_keypair(SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384)
    policy = _policy("cross-suite-policy")
    with pytest.raises(KeyValidationError, match="Suite mismatch"):
        seal_envelope(b"cross-suite", sender=alice_1, recipient=bob_2.public, policy=policy)


def test_attack_surreptitious_forwarding_blocked_by_sender_id_binding() -> None:
    """Mallory intercepts Alice->Bob envelope, replaces sender_id with Mallory's ID, and re-signs.

    Even though Mallory's outer signature is valid, `sender_id` is bound into both the
    NIST SP 800-227 KDF combiner and AEAD AAD — so Bob derives a different key and AEAD fails!
    """
    suite = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
    alice = generate_signing_keypair(suite)
    mallory = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    policy = _policy("surreptitious-forwarding")

    env = seal_envelope(
        b"pay $1000", sender=alice, recipient=bob.public, context="billing", policy=policy
    )
    parsed = _parse_envelope(env)

    # Attack 1: Mallory re-signs Alice's exact signed_body without changing sender_id
    m_sig_pq = mallory.pq_object().sign(parsed.signed_body, context=_sig_pq_context(parsed.info.suite))
    m_sig_cl = _sign_classical(mallory, parsed.signed_body)
    forged_keep_id = (
        parsed.signed_body
        + struct.pack(">H", len(m_sig_pq))
        + m_sig_pq
        + struct.pack(">H", len(m_sig_cl))
        + m_sig_cl
    )
    with pytest.raises(AuthenticationError, match="sender_id"):
        open_envelope(forged_keep_id, recipient=bob, sender=mallory.public, policy=policy)

    # Attack 2: Mallory rewrites sender_id in header to Mallory's ID and produces valid signatures
    rewritten_body = (
        parsed.signed_body[:10] + mallory.key_id + parsed.signed_body[42:]
    )
    m_sig_pq2 = mallory.pq_object().sign(rewritten_body, context=_sig_pq_context(parsed.info.suite))
    m_sig_cl2 = _sign_classical(mallory, rewritten_body)
    forged_swap_id = (
        rewritten_body
        + struct.pack(">H", len(m_sig_pq2))
        + m_sig_pq2
        + struct.pack(">H", len(m_sig_cl2))
        + m_sig_cl2
    )
    # Signatures verify, decapsulation runs, but KDF+AAD mismatch causes AEAD rejection!
    with pytest.raises(DecryptionError, match="AEAD"):
        open_envelope(forged_swap_id, recipient=bob, sender=mallory.public, policy=policy)


@pytest.mark.parametrize(
    "suite_id",
    [
        SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519,
        SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384,
    ],
)
def test_attack_hybrid_signature_stripping_each_component_independently(suite_id: SuiteId) -> None:
    """Corrupting EITHER the PQ signature OR the classical signature MUST fail authentication."""
    alice = generate_signing_keypair(suite_id)
    bob = generate_encryption_keypair(suite_id)
    policy = _policy("sig-stripping")
    env = bytearray(
        seal_envelope(b"both-must-verify", sender=alice, recipient=bob.public, policy=policy)
    )
    parsed = _parse_envelope(bytes(env))

    sig_pq_start = len(parsed.signed_body) + 2
    sig_cl_start = sig_pq_start + parsed.info.sig_pq_len + 2

    # Flip 1 bit in ML-DSA signature only
    bad_pq = bytearray(env)
    bad_pq[sig_pq_start + 5] ^= 0x01
    with pytest.raises(AuthenticationError, match="ML-DSA"):
        open_envelope(bytes(bad_pq), recipient=bob, sender=alice.public, policy=policy)

    # Flip 1 bit in classical signature (Ed25519 / ECDSA-P384) only
    bad_cl = bytearray(env)
    bad_cl[sig_cl_start + 5] ^= 0x01
    with pytest.raises(AuthenticationError):
        open_envelope(bytes(bad_cl), recipient=bob, sender=alice.public, policy=policy)


def test_attack_tampered_mlkem_ciphertext_and_implicit_rejection() -> None:
    """Even if a compromised signer re-signed a tampered ML-KEM ciphertext, implicit rejection fails AEAD."""
    suite = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
    alice = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    policy = _policy("tampered-mlkem")
    env = seal_envelope(b"secret", sender=alice, recipient=bob.public, context="c", policy=policy)
    parsed = _parse_envelope(env)

    # 1. Naive network tamper on ct_pq fails fast at signature verification BEFORE decapsulation
    raw_bad = bytearray(env)
    ct_pq_offset = 74 + 2 + len(parsed.info.context) + 2
    raw_bad[ct_pq_offset + 10] ^= 0xFF
    with pytest.raises(AuthenticationError):
        open_envelope(bytes(raw_bad), recipient=bob, sender=alice.public, policy=policy)

    # 2. Even if re-signed with Alice's key, ML-KEM implicit rejection + combiner binding fails AEAD
    tampered_body = bytearray(parsed.signed_body)
    tampered_body[ct_pq_offset + 10] ^= 0xFF
    tb = bytes(tampered_body)
    resig_pq = alice.pq_object().sign(tb, context=_sig_pq_context(parsed.info.suite))
    resig_cl = _sign_classical(alice, tb)
    resigned = (
        tb
        + struct.pack(">H", len(resig_pq))
        + resig_pq
        + struct.pack(">H", len(resig_cl))
        + resig_cl
    )
    with pytest.raises(DecryptionError):
        open_envelope(resigned, recipient=bob, sender=alice.public, policy=policy)


def test_attack_context_redirection_and_wrong_recipient() -> None:
    suite = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
    alice = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    charlie = generate_encryption_keypair(suite)
    policy = _policy("context-redirection")

    env = seal_envelope(
        b"sandbox-order", sender=alice, recipient=bob.public, context="sandbox", policy=policy
    )

    with pytest.raises(PolicyViolationError, match="context"):
        open_envelope(
            env, recipient=bob, sender=alice.public, expected_context="production", policy=policy
        )

    with pytest.raises(AuthenticationError, match="recipient_id"):
        open_envelope(env, recipient=charlie, sender=alice.public, policy=policy)


def test_policy_monotonic_suite_retirement_vs_archive_read_and_revocation(tmp_path: Path) -> None:
    s1 = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
    s2 = SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384

    alice1 = generate_signing_keypair(s1)
    bob1 = generate_encryption_keypair(s1)
    alice2 = generate_signing_keypair(s2)
    bob2 = generate_encryption_keypair(s2)

    policy = PeerPolicy.default("b2b-route-1", required_context="orders")
    assert policy.epoch == 1

    # Seal under Suite 1 while allowed
    env1 = seal_envelope(b"legacy-v1-order", sender=alice1, recipient=bob1.public, context="orders", policy=policy)
    pt, dec = open_envelope(env1, recipient=bob1, sender=alice1.public, policy=policy)
    assert pt == b"legacy-v1-order"
    assert dec.policy_decision is not None and dec.policy_decision.mode == "live"

    # Retire Suite 1 for live admission, permitting explicit archive_read
    policy_v2 = policy.retire_suite(s1, allow_archive_read=True)
    assert policy_v2.epoch == 2

    # Live seal & live open under retired Suite 1 MUST FAIL (no-resurrection)
    with pytest.raises(PolicyViolationError, match="retired"):
        seal_envelope(b"new-under-retired", sender=alice1, recipient=bob1.public, context="orders", policy=policy_v2)
    with pytest.raises(PolicyViolationError, match="retired"):
        open_envelope(env1, recipient=bob1, sender=alice1.public, policy=policy_v2)

    # Explicit archive_read succeeds with audit warning
    pt_arch, info_arch = open_envelope(
        env1, recipient=bob1, sender=alice1.public, policy=policy_v2, archive_read=True
    )
    assert pt_arch == b"legacy-v1-order"
    assert info_arch.policy_decision is not None
    assert info_arch.policy_decision.mode == "archive_read"
    assert info_arch.policy_decision.warning is not None

    # Suite 2 continues working in live mode
    env2 = seal_envelope(b"new-p384-order", sender=alice2, recipient=bob2.public, context="orders", policy=policy_v2)
    pt2, _ = open_envelope(env2, recipient=bob2, sender=alice2.public, policy=policy_v2)
    assert pt2 == b"new-p384-order"

    # Revoking sender OR recipient key permanently blocks opening
    policy_rev_sender = policy_v2.revoke_key(alice2.key_id_hex)
    with pytest.raises(PolicyViolationError, match="Sender key"):
        open_envelope(env2, recipient=bob2, sender=alice2.public, policy=policy_rev_sender)

    policy_rev_recip = policy_v2.revoke_key(bob2.key_id_hex)
    with pytest.raises(PolicyViolationError, match="Recipient key"):
        open_envelope(env2, recipient=bob2, sender=alice2.public, policy=policy_rev_recip)

    # Persistence round-trip
    pfile = tmp_path / "policy.json"
    policy_rev_sender.save(pfile)
    assert PeerPolicy.load(pfile) == policy_rev_sender


def test_strict_canonical_framing_rejects_malformed_inputs() -> None:
    suite = SuiteId.PQONLY_MLKEM1024_MLDSA87
    alice = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    policy = _policy("strict-framing")
    env = seal_envelope(b"canonical", sender=alice, recipient=bob.public, policy=policy)

    # Trailing bytes rejected
    with pytest.raises(EnvelopeFormatError, match="Trailing"):
        inspect_envelope(env + b"\x00")

    # Truncated input rejected
    with pytest.raises(EnvelopeFormatError):
        inspect_envelope(env[:-1])

    # Oversize rejected before parsing
    with pytest.raises(EnvelopeFormatError, match="max_bytes"):
        inspect_envelope(env, max_bytes=len(env) - 1)

    # Bad magic rejected
    with pytest.raises(EnvelopeFormatError, match="magic"):
        inspect_envelope(b"BADMGC" + env[6:])

    # Non-zero flags rejected
    bad_flags = env[:8] + struct.pack(">H", 0x0001) + env[10:]
    with pytest.raises(EnvelopeFormatError, match="flags"):
        inspect_envelope(bad_flags)

    # Unknown suite_id rejected
    bad_suite = env[:6] + struct.pack(">H", 0x9999) + env[8:]
    with pytest.raises(EnvelopeFormatError, match="Unknown suite_id"):
        inspect_envelope(bad_suite)


def test_cli_end_to_end(tmp_path: Path) -> None:
    keys_dir = tmp_path / "keys"
    assert cli_main(["keygen", "--name", "alice", "--role", "sign", "--out-dir", str(keys_dir)]) == 0
    assert cli_main(["keygen", "--name", "bob", "--role", "encrypt", "--out-dir", str(keys_dir)]) == 0

    # D1: CLI seal/open require an explicit --policy file
    policy_path = tmp_path / "policy.json"
    PeerPolicy.default("cli-test-policy").save(policy_path)

    msg_in = tmp_path / "msg.txt"
    env_out = tmp_path / "msg.pqev1"
    msg_dec = tmp_path / "msg.dec.txt"
    msg_in.write_bytes(b"Hello post-quantum world!")

    assert (
        cli_main(
            [
                "seal",
                "--sender-key",
                str(keys_dir / "alice.sign.key.json"),
                "--recipient-pub",
                str(keys_dir / "bob.enc.pub.json"),
                "--context",
                "cli-test",
                "--policy",
                str(policy_path),
                "-i",
                str(msg_in),
                "-o",
                str(env_out),
            ]
        )
        == 0
    )
    assert cli_main(["inspect", str(env_out)]) == 0
    assert (
        cli_main(
            [
                "open",
                "--recipient-key",
                str(keys_dir / "bob.enc.key.json"),
                "--sender-pub",
                str(keys_dir / "alice.sign.pub.json"),
                "--context",
                "cli-test",
                "--policy",
                str(policy_path),
                "-i",
                str(env_out),
                "-o",
                str(msg_dec),
            ]
        )
        == 0
    )
    assert msg_dec.read_bytes() == b"Hello post-quantum world!"


def test_synthetic_test_vectors_v1_open_and_verify() -> None:
    import base64

    vec_path = Path(__file__).resolve().parents[1] / "vectors" / "test_vectors_v1.json"
    data = json.loads(vec_path.read_text(encoding="utf-8"))
    assert data["format"] == "pqenv-test-vectors-v1"
    assert len(data["vectors"]) == 3

    policy = _policy("test-vectors-v1")

    for vec in data["vectors"]:
        sk = SigningKeyPair.from_dict(vec["sender_key"])
        ek = EncryptionKeyPair.from_dict(vec["recipient_key"])
        env = base64.urlsafe_b64decode(vec["envelope_b64"].encode("ascii"))
        info = inspect_envelope(env)
        assert int(info.suite.suite_id) == vec["suite_id"]
        assert info.total_bytes == vec["envelope_bytes"]
        assert info.header_hash.hex() == vec["header_hash_hex"]

        pt, _ = open_envelope(
            env,
            recipient=ek,
            sender=sk.public,
            expected_context=vec["context"],
            policy=policy,
        )
        assert pt == vec["plaintext_utf8"].encode("utf-8")
