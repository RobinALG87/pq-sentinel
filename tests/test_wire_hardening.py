# SPDX-License-Identifier: Apache-2.0
"""Regression tests for wire-format hardening: mandatory policy and typed key checks.

Fail closed when policy is absent: `seal_envelope`, `open_envelope`,
`seal_stream` and `open_stream` raise `PolicyViolationError` on `policy=None`
BEFORE any crypto or plaintext output. Ordinary local use opts in explicitly
with `PeerPolicy.default(policy_id=...)`.

Wire/API robustness: key roles are validated with `isinstance` at all
seal/open boundaries and wrong-typed keys raise `KeyValidationError` — never a
raw `AttributeError` outside the PQEnvError hierarchy. Suite checks,
signature-before-decapsulation, zero provisional plaintext, parser bounds and
all wire formats are preserved.

Every seal/open call in this file passes an explicit synthetic `PeerPolicy`,
except the dedicated fail-closed tests that deliberately omit it.

Policy snapshots are constructed directly via the `PeerPolicy` dataclass
(fields validated in `__post_init__`) so these tests depend only on the
`check_seal`/`check_open` semantics, not on policy helper methods.
"""

from __future__ import annotations

from pathlib import Path
from typing import cast

import pytest

from pqenv.envelope import EnvelopeInfo, inspect_envelope, open_envelope, seal_envelope
from pqenv.errors import (
    AuthenticationError,
    EnvelopeFormatError,
    KeyValidationError,
    PQEnvError,
    PolicyViolationError,
)
from pqenv.keys import (
    EncryptionKeyPair,
    EncryptionPublicKey,
    SigningKeyPair,
    SigningPublicKey,
    generate_encryption_keypair,
    generate_signing_keypair,
)
from pqenv.policy import PeerPolicy
from pqenv.stream import _FIXED_HEADER_LEN, StreamEnvelopeInfo, open_stream, seal_stream
from pqenv.suites import SuiteId, get_suite

SUITE_V1: SuiteId = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519  # 0x0001
SUITE_PQONLY: SuiteId = SuiteId.PQONLY_MLKEM1024_MLDSA87  # 0x0003
ALL_SUITE_IDS = frozenset({0x0001, 0x0002, 0x0003, 0x0004})


@pytest.fixture(scope="module")
def alice() -> SigningKeyPair:
    return generate_signing_keypair(SUITE_V1)


@pytest.fixture(scope="module")
def bob() -> EncryptionKeyPair:
    return generate_encryption_keypair(SUITE_V1)


@pytest.fixture(scope="module")
def carol_pqonly() -> EncryptionKeyPair:
    """Suite 0x0003 encryption keypair for cross-suite mismatch checks."""
    return generate_encryption_keypair(SUITE_PQONLY)


@pytest.fixture(scope="module")
def policy() -> PeerPolicy:
    """Explicit synthetic policy for ordinary local use (explicit opt-in)."""
    return PeerPolicy.default(policy_id="wire-hardening")


def _policy_with_retired_suite(suite_id: int) -> PeerPolicy:
    return PeerPolicy(
        policy_id="wire-retired",
        epoch=2,
        allowed_suites=ALL_SUITE_IDS - {suite_id},
        retired_suites=frozenset({suite_id}),
        archived_read_suites=frozenset(),
        revoked_key_ids=frozenset(),
    )


def _policy_with_revoked_sender(sender_key_id_hex: str) -> PeerPolicy:
    return PeerPolicy(
        policy_id="wire-revoked",
        epoch=2,
        allowed_suites=ALL_SUITE_IDS,
        retired_suites=frozenset(),
        archived_read_suites=frozenset(),
        revoked_key_ids=frozenset({sender_key_id_hex.lower()}),
    )


def _seal(sender: object, recipient: object, policy: PeerPolicy, plaintext: bytes = b"wire-payload") -> bytes:
    """Seal with deliberately untyped key arguments (runtime role checks are under test)."""
    return seal_envelope(
        plaintext,
        sender=cast(SigningKeyPair, sender),
        recipient=cast(EncryptionPublicKey, recipient),
        policy=policy,
    )


def _open(envelope: bytes, recipient: object, sender: object, policy: PeerPolicy) -> tuple[bytes, EnvelopeInfo]:
    """Open with deliberately untyped key arguments (runtime role checks are under test)."""
    return open_envelope(
        envelope,
        recipient=cast(EncryptionKeyPair, recipient),
        sender=cast(SigningPublicKey, sender),
        policy=policy,
    )


def _seal_stream(
    src: Path,
    out: Path,
    sender: object,
    recipient: object,
    policy: PeerPolicy,
    chunk_size: int = 4096,
) -> StreamEnvelopeInfo:
    return seal_stream(
        src,
        out,
        sender=cast(SigningKeyPair, sender),
        recipient=cast(EncryptionPublicKey, recipient),
        chunk_size=chunk_size,
        policy=policy,
    )


def _open_stream(src: Path, out: Path, recipient: object, sender: object, policy: PeerPolicy) -> StreamEnvelopeInfo:
    return open_stream(
        src,
        out,
        recipient=cast(EncryptionKeyPair, recipient),
        sender=cast(SigningPublicKey, sender),
        policy=policy,
    )


def _boom(self: object) -> object:
    raise AssertionError("crypto primitive touched before the policy gate")


# ---------------------------------------------------------------------------
# Fail closed when policy is absent
# ---------------------------------------------------------------------------


def test_seal_envelope_policy_none_raises_before_crypto(
    alice: SigningKeyPair, bob: EncryptionKeyPair, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(EncryptionPublicKey, "pq_object", _boom)
    monkeypatch.setattr(SigningKeyPair, "pq_object", _boom)
    with pytest.raises(PolicyViolationError, match="fail-closed") as excinfo:
        seal_envelope(b"secret", sender=alice, recipient=bob.public)  # no policy
    assert isinstance(excinfo.value, PQEnvError)
    assert "PeerPolicy.default" in str(excinfo.value)


def test_policy_none_gate_precedes_key_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    # policy=None must raise PolicyViolationError even when the keys are also
    # wrong-typed: the policy gate runs before any key attribute access.
    with pytest.raises(PolicyViolationError, match="fail-closed"):
        seal_envelope(
            b"secret",
            sender=cast(SigningKeyPair, None),
            recipient=cast(EncryptionPublicKey, None),
        )
    with pytest.raises(PolicyViolationError, match="fail-closed"):
        open_envelope(
            b"\x00" * 100,
            recipient=cast(EncryptionKeyPair, None),
            sender=cast(SigningPublicKey, None),
        )


def test_open_envelope_policy_none_raises_before_crypto(
    alice: SigningKeyPair,
    bob: EncryptionKeyPair,
    policy: PeerPolicy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = _seal(alice, bob.public, policy, b"top-secret")
    monkeypatch.setattr(EncryptionKeyPair, "pq_object", _boom)
    monkeypatch.setattr(SigningPublicKey, "pq_object", _boom)
    with pytest.raises(PolicyViolationError, match="fail-closed"):
        open_envelope(env, recipient=bob, sender=alice.public)  # no policy


def test_open_envelope_policy_none_no_longer_bypasses_retired_suite(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy
) -> None:
    """Regression: `policy=None` used to return
    plaintext under a retired suite. It must now fail closed."""
    env = _seal(alice, bob.public, policy, b"top-secret")
    retired = _policy_with_retired_suite(int(SUITE_V1))
    # control: the explicit retiring policy refuses the open
    with pytest.raises(PolicyViolationError):
        _open(env, bob, alice.public, retired)
    # Omitting the policy must not bypass enforcement (previously leaked plaintext)
    with pytest.raises(PolicyViolationError, match="fail-closed"):
        open_envelope(env, recipient=bob, sender=alice.public)


def test_open_envelope_policy_none_no_longer_bypasses_revocation(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy
) -> None:
    """Regression: `policy=None` must not bypass sender revocation."""
    env = _seal(alice, bob.public, policy, b"top-secret")
    revoked = _policy_with_revoked_sender(alice.public.key_id_hex)
    # control: the explicit revoking policy refuses the open
    with pytest.raises(PolicyViolationError):
        _open(env, bob, alice.public, revoked)
    # Omitting the policy must not bypass enforcement
    with pytest.raises(PolicyViolationError, match="fail-closed"):
        open_envelope(env, recipient=bob, sender=alice.public)


def test_seal_stream_policy_none_raises_and_creates_no_files(
    alice: SigningKeyPair,
    bob: EncryptionKeyPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = tmp_path / "input.bin"
    src.write_bytes(b"A" * 5000)
    out = tmp_path / "sealed.pqenv"
    monkeypatch.setattr(EncryptionPublicKey, "pq_object", _boom)
    monkeypatch.setattr(SigningKeyPair, "pq_object", _boom)
    with pytest.raises(PolicyViolationError, match="fail-closed"):
        seal_stream(src, out, sender=alice, recipient=bob.public)  # no policy
    assert not out.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["input.bin"]


def test_open_stream_policy_none_raises_and_creates_no_files(
    alice: SigningKeyPair,
    bob: EncryptionKeyPair,
    policy: PeerPolicy,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = tmp_path / "input.bin"
    src.write_bytes(b"A" * 5000)
    sealed = tmp_path / "sealed.pqenv"
    _seal_stream(src, sealed, alice, bob.public, policy)
    out = tmp_path / "opened.bin"
    monkeypatch.setattr(EncryptionKeyPair, "pq_object", _boom)
    monkeypatch.setattr(SigningPublicKey, "pq_object", _boom)
    with pytest.raises(PolicyViolationError, match="fail-closed"):
        open_stream(sealed, out, recipient=bob, sender=alice.public)  # no policy
    assert not out.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["input.bin", "sealed.pqenv"]


# ---------------------------------------------------------------------------
# Strict key-role validation at seal/open boundaries
# ---------------------------------------------------------------------------


def test_seal_envelope_rejects_wrong_key_roles(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy
) -> None:
    # bob.public as sender is the key-role confusion case (previously raw
    # AttributeError at sign time); bob (keypair) as sender is the seal-side variant.
    for bad_sender in (alice.public, bob.public, bob, None, "not-a-key"):
        with pytest.raises(KeyValidationError) as excinfo:
            _seal(bad_sender, bob.public, policy)
        assert isinstance(excinfo.value, PQEnvError)
        assert not isinstance(excinfo.value, AttributeError)
    for bad_recipient in (bob, alice.public, alice, None, 42):
        with pytest.raises(KeyValidationError) as excinfo:
            _seal(alice, bad_recipient, policy)
        assert not isinstance(excinfo.value, AttributeError)


def test_open_envelope_rejects_wrong_key_roles(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy
) -> None:
    env = _seal(alice, bob.public, policy)
    for bad_recipient in (bob.public, alice, alice.public, None):
        with pytest.raises(KeyValidationError) as excinfo:
            _open(env, bad_recipient, alice.public, policy)
        assert not isinstance(excinfo.value, AttributeError)
    # bob.public as sender is the exact key-role confusion repro (previously raw
    # AttributeError: 'MLKEM768PublicKey' object has no attribute 'verify').
    for bad_sender in (alice, bob.public, bob, None):
        with pytest.raises(KeyValidationError) as excinfo:
            _open(env, bob, bad_sender, policy)
        assert not isinstance(excinfo.value, AttributeError)


def test_open_envelope_role_swap_with_crafted_sender_id(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy
) -> None:
    """Full key-role confusion attack shape: the envelope's sender_id field is rewritten
    to the encryption key's key_id and that encryption key is passed as `sender`.
    Without strict role validation the identity check passed and a raw AttributeError escaped at
    verify time; now KeyValidationError is raised at the boundary, before parsing.
    """
    env = bytearray(_seal(alice, bob.public, policy, b"f1-repro"))
    env[10:42] = bob.public.key_id  # sender_id field (magic 6 + suite 2 + flags 2)
    with pytest.raises(KeyValidationError) as excinfo:
        _open(bytes(env), bob, bob.public, policy)
    assert isinstance(excinfo.value, PQEnvError)
    assert not isinstance(excinfo.value, AttributeError)


def test_seal_stream_rejects_wrong_key_roles_and_leaves_no_files(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy, tmp_path: Path
) -> None:
    src = tmp_path / "input.bin"
    src.write_bytes(b"B" * 5000)
    for idx, bad_sender in enumerate((alice.public, bob.public, None)):
        out = tmp_path / f"sealed-bad-sender-{idx}.pqenv"
        with pytest.raises(KeyValidationError):
            _seal_stream(src, out, bad_sender, bob.public, policy)
        assert not out.exists()
    for idx, bad_recipient in enumerate((bob, alice.public, None)):
        out = tmp_path / f"sealed-bad-recipient-{idx}.pqenv"
        with pytest.raises(KeyValidationError):
            _seal_stream(src, out, alice, bad_recipient, policy)
        assert not out.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["input.bin"]


def test_open_stream_rejects_wrong_key_roles_and_leaves_no_files(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy, tmp_path: Path
) -> None:
    src = tmp_path / "input.bin"
    src.write_bytes(b"B" * 5000)
    sealed = tmp_path / "sealed.pqenv"
    _seal_stream(src, sealed, alice, bob.public, policy)
    for idx, bad_recipient in enumerate((bob.public, alice, None)):
        out = tmp_path / f"opened-bad-recipient-{idx}.bin"
        with pytest.raises(KeyValidationError):
            _open_stream(sealed, out, bad_recipient, alice.public, policy)
        assert not out.exists()
    # bob.public as sender is the F1 stream variant.
    for idx, bad_sender in enumerate((alice, bob.public, None)):
        out = tmp_path / f"opened-bad-sender-{idx}.bin"
        with pytest.raises(KeyValidationError):
            _open_stream(sealed, out, bob, bad_sender, policy)
        assert not out.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["input.bin", "sealed.pqenv"]


# ---------------------------------------------------------------------------
# Preservation — valid roundtrips, tamper rejection and ordering guarantees
# must still hold when an explicit synthetic PeerPolicy is passed.
# ---------------------------------------------------------------------------


def test_preserve_v1_roundtrip_with_explicit_policy(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy
) -> None:
    env = _seal(alice, bob.public, policy, b"roundtrip-payload")
    pt, info = _open(env, bob, alice.public, policy)
    assert pt == b"roundtrip-payload"
    assert info.policy_decision is not None and info.policy_decision.allowed


def test_preserve_v1_tamper_rejected_with_explicit_policy(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy
) -> None:
    # flip the last byte (inside the classical signature section)
    env_sig = bytearray(_seal(alice, bob.public, policy, b"tamper-target"))
    env_sig[-1] ^= 0x01
    with pytest.raises(AuthenticationError):
        _open(bytes(env_sig), bob, alice.public, policy)
    # flip a byte inside the AEAD ciphertext area (covered by the signature:
    # encrypt-then-Sign, so this fails at signature verification, pre-decap)
    env_ct = bytearray(_seal(alice, bob.public, policy, b"tamper-target"))
    info = inspect_envelope(bytes(env_ct))
    header_len = 76 + len(info.context) + 2 + info.ct_pq_len + 2 + info.ct_cl_len
    env_ct[header_len + 4] ^= 0x01  # first ct_aead byte (after its u32 length field)
    with pytest.raises(AuthenticationError):
        _open(bytes(env_ct), bob, alice.public, policy)


def test_preserve_v1_policy_enforcement_with_explicit_policy(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy
) -> None:
    retired = _policy_with_retired_suite(int(SUITE_V1))
    with pytest.raises(PolicyViolationError):
        _seal(alice, bob.public, retired)  # seal under retired suite refused
    env = _seal(alice, bob.public, policy)
    with pytest.raises(PolicyViolationError):
        _open(env, bob, alice.public, retired)  # open under retired suite refused
    revoked = _policy_with_revoked_sender(alice.public.key_id_hex)
    with pytest.raises(PolicyViolationError):
        _open(env, bob, alice.public, revoked)  # revoked sender refused


def test_preserve_v1_suite_mismatch_still_rejected(
    alice: SigningKeyPair,
    bob: EncryptionKeyPair,
    carol_pqonly: EncryptionKeyPair,
    policy: PeerPolicy,
) -> None:
    with pytest.raises(KeyValidationError, match="Suite mismatch"):
        seal_envelope(b"x", sender=alice, recipient=carol_pqonly.public, policy=policy)
    env = _seal(alice, bob.public, policy)
    with pytest.raises(KeyValidationError, match="Suite mismatch"):
        open_envelope(env, recipient=carol_pqonly, sender=alice.public, policy=policy)


def test_preserve_v1_sigverify_precedes_decapsulation(
    alice: SigningKeyPair,
    bob: EncryptionKeyPair,
    policy: PeerPolicy,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = bytearray(_seal(alice, bob.public, policy, b"ordering"))
    env[-1] ^= 0x01  # corrupt the classical signature
    calls = {"decap": 0}
    real_pq_object = EncryptionKeyPair.pq_object

    def counting(self: EncryptionKeyPair) -> object:
        calls["decap"] += 1
        return real_pq_object(self)

    monkeypatch.setattr(EncryptionKeyPair, "pq_object", counting)
    with pytest.raises(AuthenticationError):
        _open(bytes(env), bob, alice.public, policy)
    assert calls["decap"] == 0  # zero decapsulation calls on signature failure


def test_preserve_v1_parser_bounds_with_explicit_policy(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy
) -> None:
    with pytest.raises(EnvelopeFormatError):
        open_envelope(b"PQEV1\x00" + b"\x00" * 10, recipient=bob, sender=alice.public, policy=policy)
    with pytest.raises(EnvelopeFormatError):
        open_envelope(
            b"\x00" * 100, recipient=bob, sender=alice.public, policy=policy, max_bytes=10
        )


def test_preserve_v2_stream_roundtrip_with_explicit_policy(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy, tmp_path: Path
) -> None:
    payload = bytes(range(256)) * 40  # 10240 bytes -> 3 chunks at chunk_size 4096
    src = tmp_path / "input.bin"
    src.write_bytes(payload)
    sealed = tmp_path / "sealed.pqenv"
    sinfo = _seal_stream(src, sealed, alice, bob.public, policy)
    assert sinfo.chunk_count == 3
    out = tmp_path / "opened.bin"
    oinfo = _open_stream(sealed, out, bob, alice.public, policy)
    assert out.read_bytes() == payload
    assert oinfo.policy_decision is not None and oinfo.policy_decision.allowed
    # no .pqtmp remnance after a successful open
    assert sorted(p.name for p in tmp_path.iterdir()) == ["input.bin", "opened.bin", "sealed.pqenv"]


def test_preserve_v2_stream_tamper_rejected_no_leftovers(
    alice: SigningKeyPair, bob: EncryptionKeyPair, policy: PeerPolicy, tmp_path: Path
) -> None:
    payload = bytes(range(256)) * 40
    src = tmp_path / "input.bin"
    src.write_bytes(payload)
    sealed = tmp_path / "sealed.pqenv"
    _seal_stream(src, sealed, alice, bob.public, policy)
    raw = bytearray(sealed.read_bytes())
    spec = get_suite(SUITE_V1)
    # header = fixed part + context (empty) + ct_pq_len/ct_pq + ct_cl_len/ct_cl
    header_len = _FIXED_HEADER_LEN + 0 + 2 + spec.kem_pq_ct_len + 2 + spec.kem_cl_ct_len
    raw[header_len + 9 + 5] ^= 0x01  # inside the first chunk ciphertext
    sealed.write_bytes(bytes(raw))
    out = tmp_path / "opened.bin"
    with pytest.raises(AuthenticationError):
        _open_stream(sealed, out, bob, alice.public, policy)
    assert not out.exists()
    # no output file and no .pqtmp remnance after the rejected open
    assert sorted(p.name for p in tmp_path.iterdir()) == ["input.bin", "sealed.pqenv"]


def test_preserve_v2_stream_sigverify_precedes_decapsulation(
    alice: SigningKeyPair,
    bob: EncryptionKeyPair,
    policy: PeerPolicy,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = tmp_path / "input.bin"
    src.write_bytes(b"C" * 5000)
    sealed = tmp_path / "sealed.pqenv"
    _seal_stream(src, sealed, alice, bob.public, policy)
    raw = bytearray(sealed.read_bytes())
    raw[-1] ^= 0x01  # corrupt the classical stream signature (last byte)
    sealed.write_bytes(bytes(raw))
    calls = {"decap": 0}
    real_pq_object = EncryptionKeyPair.pq_object

    def counting(self: EncryptionKeyPair) -> object:
        calls["decap"] += 1
        return real_pq_object(self)

    monkeypatch.setattr(EncryptionKeyPair, "pq_object", counting)
    out = tmp_path / "opened.bin"
    with pytest.raises(AuthenticationError):
        _open_stream(sealed, out, bob, alice.public, policy)
    assert calls["decap"] == 0  # zero decapsulation calls on signature failure
    assert not out.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["input.bin", "sealed.pqenv"]
