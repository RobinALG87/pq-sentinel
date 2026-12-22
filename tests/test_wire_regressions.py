# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the wire format, crypto core, streaming and vault.

Each test pins one hardening property: registry-pinned suites, keypair/suite
consistency, no secrets in repr, low-S ECDSA signing, interrupt-safe temp-file
cleanup, ACL ordering, typed errors for hostile key files, input bounds, safe
cleanup, fsync before replace, and known-answer replay of the v2 vectors.
Synthetic keys and payloads only.
"""

from __future__ import annotations

import base64
import csv
import dataclasses
import hashlib
import inspect
import io
import json
import os
import secrets
import shutil
import subprocess
import types
from pathlib import Path
from typing import Any

import pytest

import pqenv.keys as ksm
import pqenv.keystore as ks
import pqenv.stream as stm
from pqenv.envelope import (
    P384_ORDER,
    make_aead,
    _parse_envelope,
    inspect_envelope,
    open_envelope,
    seal_envelope,
    sign_classical_message,
    verify_classical_message,
)
from pqenv.errors import (
    AuthenticationError,
    EnvelopeFormatError,
    KeystoreError,
    KeyValidationError,
    PQEnvError,
)
from pqenv.keys import (
    EncryptionKeyPair,
    EncryptionPublicKey,
    SigningKeyPair,
    SigningPublicKey,
    compute_key_id,
    generate_encryption_keypair,
    generate_signing_keypair,
)
from pqenv.keystore import load_vault, save_vault
from pqenv.policy import PeerPolicy
from pqenv.stream import open_stream, seal_stream
from pqenv.suites import SUITE_0001, SUITE_0002, SUITE_0003, SUITE_BY_ID, SuiteId, get_suite

STRONG_PW = "test-pw-synth-Str0ng-Passphrase!4c1e"
VEC_DIR = Path(__file__).resolve().parents[1] / "vectors"
ALL_SUITE_IDS = tuple(int(s) for s in SUITE_BY_ID)


def _policy(pid: str = "test-wire") -> PeerPolicy:
    return PeerPolicy.default(policy_id=pid)


def _forged_pq_only(base: Any = SUITE_0001) -> Any:
    """A non-registry SuiteSpec that keeps suite_id 0x0001 but claims PQ-only."""
    return dataclasses.replace(
        base,
        is_hybrid=False,
        classical_kem=None,
        classical_sig=None,
        kem_cl_sk_len=0,
        kem_cl_pk_len=0,
        kem_cl_ct_len=0,
        sig_cl_sk_len=0,
        sig_cl_pk_len=0,
        sig_cl_len=0,
    )


def _temps(d: Path) -> list[str]:
    return sorted(p.name for p in d.iterdir() if p.name.endswith((".pqtmp", ".pqktmp")))


# ---------------------------------------------------------------------------
# Registry-pinned suites; classical signature is never skipped
# ---------------------------------------------------------------------------


def test_get_suite_rejects_forged_suitespec() -> None:
    with pytest.raises(ValueError):
        get_suite(_forged_pq_only())
    # Genuine registry objects (and equal copies) still resolve to the registry instance.
    assert get_suite(SUITE_0002) is SUITE_0002
    assert get_suite(dataclasses.replace(SUITE_0002)) is SUITE_0002


@pytest.mark.parametrize("bad", [True, False, "\u0661", "0x0_1", "0x", " 1 x", "1_0"])
def test_get_suite_rejects_bool_and_noncanonical_text(bad: Any) -> None:
    with pytest.raises(ValueError):
        get_suite(bad)


def test_get_suite_canonical_forms_still_work() -> None:
    assert get_suite(1) is SUITE_0001
    assert get_suite(SuiteId(2)) is SUITE_0002
    assert get_suite("0x0003") is SUITE_0003
    assert get_suite("3") is SUITE_0003
    assert get_suite(" Hybrid-MLKEM1024-P384 ") is SUITE_0002


def test_key_constructors_reject_forged_suitespec() -> None:
    real = generate_signing_keypair(1)
    forged = _forged_pq_only()
    with pytest.raises(KeyValidationError):
        SigningPublicKey(
            suite=forged,
            pk_pq=real.public.pk_pq,
            pk_cl=b"",
            key_id=compute_key_id(SuiteId(1), "sign", real.public.pk_pq, b""),
        )
    enc = generate_encryption_keypair(1)
    with pytest.raises(KeyValidationError):
        EncryptionPublicKey(
            suite=forged,
            pk_pq=enc.public.pk_pq,
            pk_cl=b"",
            key_id=compute_key_id(SuiteId(1), "encrypt", enc.public.pk_pq, b""),
        )
    with pytest.raises((KeyValidationError, ValueError)):
        generate_signing_keypair(forged)
    with pytest.raises((KeyValidationError, ValueError)):
        generate_encryption_keypair(forged)
    with pytest.raises(KeyValidationError):
        SigningPublicKey(suite=SuiteId(1), pk_pq=b"", pk_cl=b"", key_id=b"")  # type: ignore[arg-type]


def _zero_classical_sig(env: bytes, sig_cl_len: int) -> bytes:
    return env[:-sig_cl_len] + b"\x00" * sig_cl_len


def test_open_never_skips_classical_signature_even_if_key_suite_is_mutated() -> None:
    sender = generate_signing_keypair(1)
    rcpt = generate_encryption_keypair(1)
    pol = _policy()
    env = seal_envelope(b"pq-only-signed?", sender=sender, recipient=rcpt.public, policy=pol)
    bad = _zero_classical_sig(env, SUITE_0001.sig_cl_len)
    pub = SigningPublicKey.from_dict(sender.public.to_dict())
    object.__setattr__(pub, "suite", _forged_pq_only())  # bypass __post_init__ deliberately
    with pytest.raises((KeyValidationError, AuthenticationError)):
        open_envelope(bad, recipient=rcpt, sender=pub, policy=pol)
    # And with the genuine key the zeroed classical signature is rejected.
    with pytest.raises(AuthenticationError):
        open_envelope(bad, recipient=rcpt, sender=sender.public, policy=pol)


def test_verify_classical_message_rejects_mutated_suite_directly() -> None:
    sender = generate_signing_keypair(1)
    pub = SigningPublicKey.from_dict(sender.public.to_dict())
    object.__setattr__(pub, "suite", _forged_pq_only())
    with pytest.raises((KeyValidationError, AuthenticationError)):
        verify_classical_message(pub, b"\x00" * 64, b"msg")


def test_stream_open_never_skips_classical_signature(tmp_path: Path) -> None:
    sender = generate_signing_keypair(1)
    rcpt = generate_encryption_keypair(1)
    pol = _policy()
    src = tmp_path / "in.bin"
    src.write_bytes(b"x" * 5000)
    sealed = tmp_path / "s.pqe2"
    seal_stream(src, sealed, sender=sender, recipient=rcpt.public, chunk_size=4096, policy=pol)
    raw = sealed.read_bytes()
    sealed.write_bytes(_zero_classical_sig(raw, SUITE_0001.sig_cl_len))
    pub = SigningPublicKey.from_dict(sender.public.to_dict())
    object.__setattr__(pub, "suite", _forged_pq_only())
    out = tmp_path / "out.bin"
    with pytest.raises((KeyValidationError, AuthenticationError)):
        open_stream(sealed, out, recipient=rcpt, sender=pub, policy=pol)
    assert not out.exists()
    assert _temps(tmp_path) == []


# ---------------------------------------------------------------------------
# Keypair suite must equal embedded public-key suite
# ---------------------------------------------------------------------------


def test_keypair_public_suite_mismatch_rejected() -> None:
    e2 = generate_encryption_keypair(2)
    with pytest.raises(KeyValidationError):
        EncryptionKeyPair(suite=SUITE_0003, seed_pq=e2.seed_pq, sk_cl=b"", public=e2.public)
    s2 = generate_signing_keypair(2)
    with pytest.raises(KeyValidationError):
        SigningKeyPair(suite=SUITE_0003, seed_pq=s2.seed_pq, sk_cl=b"", public=s2.public)


def test_keypair_public_wrong_type_rejected() -> None:
    e1 = generate_encryption_keypair(1)
    s1 = generate_signing_keypair(1)
    with pytest.raises(KeyValidationError):
        EncryptionKeyPair(suite=SUITE_0001, seed_pq=e1.seed_pq, sk_cl=e1.sk_cl, public=s1.public)  # type: ignore[arg-type]
    with pytest.raises(KeyValidationError):
        SigningKeyPair(suite=SUITE_0001, seed_pq=s1.seed_pq, sk_cl=s1.sk_cl, public=e1.public)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# No secret material in repr/str
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("sid", ALL_SUITE_IDS)
def test_keypair_repr_hides_secret_fields(sid: int) -> None:
    for kp in (generate_encryption_keypair(sid), generate_signing_keypair(sid)):
        text = repr(kp) + str(kp)
        for secret in (kp.seed_pq, kp.sk_cl):
            if not secret:
                continue
            assert repr(secret) not in text
            assert secret.hex() not in text
            assert base64.urlsafe_b64encode(secret).decode() not in text
        assert kp.key_id_hex in text or "key_id" in text or type(kp).__name__ in text


# ---------------------------------------------------------------------------
# ECDSA-P384 low-S on sign (verification stays lenient by design)
# ---------------------------------------------------------------------------


def test_ecdsa_p384_sign_emits_low_s() -> None:
    kp = generate_signing_keypair(2)
    for i in range(40):
        sig = sign_classical_message(kp, b"low-s-%d" % i)
        s = int.from_bytes(sig[48:], "big")
        assert 1 <= s <= P384_ORDER // 2, f"high-S signature emitted on iteration {i}"


def test_high_s_still_verifies_for_backward_compatibility() -> None:
    kp = generate_signing_keypair(2)
    msg = b"compat"
    sig = sign_classical_message(kp, msg)
    r = sig[:48]
    s = int.from_bytes(sig[48:], "big")
    high = r + (P384_ORDER - s).to_bytes(48, "big")
    verify_classical_message(kp.public, sig, msg)
    verify_classical_message(kp.public, high, msg)  # must NOT raise (existing envelopes)


# ---------------------------------------------------------------------------
# BaseException (Ctrl-C) never leaves .pqtmp / .pqktmp behind
# ---------------------------------------------------------------------------


def _os_shim(**overrides: Any) -> types.SimpleNamespace:
    base: dict[str, Any] = dict(
        urandom=os.urandom, getpid=os.getpid, open=os.open, write=os.write, close=os.close,
        replace=os.replace, environ=os.environ, fsync=os.fsync, chmod=os.chmod,
    )
    base.update(overrides)
    return types.SimpleNamespace(**base)


def test_keys_save_keyboardinterrupt_at_replace_leaves_no_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kp = generate_encryption_keypair(1)
    target = tmp_path / "k.json"
    target.write_bytes(b"ORIGINAL")

    def kb_replace(a: Any, b: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(ksm, "os", _os_shim(replace=kb_replace))
    with pytest.raises(KeyboardInterrupt):
        kp.save(target)
    assert _temps(tmp_path) == []
    assert target.read_bytes() == b"ORIGINAL"


def test_save_vault_keyboardinterrupt_midwrite_leaves_no_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kp = generate_encryption_keypair(1)
    target = tmp_path / "v.pqk"
    calls = {"n": 0}
    real_write = os.write

    def kb_write(fd: int, data: Any) -> int:
        calls["n"] += 1
        if calls["n"] == 1:
            return real_write(fd, bytes(data)[:100])
        raise KeyboardInterrupt

    monkeypatch.setattr(ks, "os", _os_shim(write=kb_write))
    with pytest.raises(KeyboardInterrupt):
        save_vault(kp, target, STRONG_PW)
    assert _temps(tmp_path) == []
    assert not target.exists()


class _InterruptingAead:
    """Wraps a real AEAD; raises KeyboardInterrupt on the N-th call of `op`."""

    def __init__(self, inner: Any, op: str, at: int) -> None:
        self._inner = inner
        self._op = op
        self._at = at
        self._n = 0

    def _maybe(self) -> None:
        self._n += 1
        if self._n == self._at:
            raise KeyboardInterrupt

    def encrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        if self._op == "encrypt":
            self._maybe()
        out: bytes = self._inner.encrypt(nonce, data, aad)
        return out

    def decrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
        if self._op == "decrypt":
            self._maybe()
        out: bytes = self._inner.decrypt(nonce, data, aad)
        return out


def _stream_fixture(tmp_path: Path) -> tuple[SigningKeyPair, EncryptionKeyPair, Path, bytes]:
    sender = generate_signing_keypair(1)
    rcpt = generate_encryption_keypair(1)
    pt = (b"STREAM-SECRET-PLAINTEXT" * 800)[: 4096 * 3]
    src = tmp_path / "in.bin"
    src.write_bytes(pt)
    return sender, rcpt, src, pt


def test_open_stream_keyboardinterrupt_mid_decrypt_leaves_no_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sender, rcpt, src, _ = _stream_fixture(tmp_path)
    pol = _policy()
    sealed = tmp_path / "s.pqe2"
    seal_stream(src, sealed, sender=sender, recipient=rcpt.public, chunk_size=4096, policy=pol)
    real_make = make_aead
    monkeypatch.setattr(stm, "make_aead", lambda suite, key: _InterruptingAead(real_make(suite, key), "decrypt", 2))
    out = tmp_path / "out.bin"
    with pytest.raises(KeyboardInterrupt):
        open_stream(sealed, out, recipient=rcpt, sender=sender.public, policy=pol)
    assert not out.exists()
    assert _temps(tmp_path) == []


def test_seal_stream_keyboardinterrupt_leaves_no_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sender, rcpt, src, _ = _stream_fixture(tmp_path)
    real_make = make_aead
    monkeypatch.setattr(stm, "make_aead", lambda suite, key: _InterruptingAead(real_make(suite, key), "encrypt", 2))
    out = tmp_path / "s.pqe2"
    with pytest.raises(KeyboardInterrupt):
        seal_stream(src, out, sender=sender, recipient=rcpt.public, chunk_size=4096, policy=_policy())
    assert not out.exists()
    assert _temps(tmp_path) == []


# ---------------------------------------------------------------------------
# Decrypted-plaintext temp gets the restrictive ACL before any plaintext
# ---------------------------------------------------------------------------


def test_open_stream_acl_applied_before_first_plaintext_byte(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sender, rcpt, src, pt = _stream_fixture(tmp_path)
    pol = _policy()
    sealed = tmp_path / "s.pqe2"
    seal_stream(src, sealed, sender=sender, recipient=rcpt.public, chunk_size=4096, policy=pol)
    seen: list[tuple[str, int]] = []
    real_acl = ksm._apply_restrictive_acl

    def spy(path: Path) -> None:
        seen.append((path.name, os.stat(path).st_size))
        real_acl(path)

    monkeypatch.setattr(ksm, "_apply_restrictive_acl", spy)
    out = tmp_path / "out.bin"
    open_stream(sealed, out, recipient=rcpt, sender=sender.public, policy=pol)
    assert out.read_bytes() == pt
    assert len(seen) == 1, seen
    assert seen[0][0].endswith(".pqtmp")
    assert seen[0][1] == 0, "plaintext bytes existed on disk before the restrictive ACL"


# ---------------------------------------------------------------------------
# ACL principal comes from the process token, not from env vars
# ---------------------------------------------------------------------------


def _user_trustee() -> str:
    """The current user as SDDL prints it: the SID, or `LA` for the built-in
    Administrator account (RID 500, used by CI runners)."""
    proc = subprocess.run(["whoami", "/user", "/fo", "csv"], capture_output=True, timeout=60)
    assert proc.returncode == 0
    rows = list(csv.reader(io.StringIO(proc.stdout.decode("mbcs", errors="replace"))))
    sid = rows[1][1]
    return "LA" if sid.endswith("-500") else sid


def _sddl(path: Path) -> str:
    sddl_file = path.with_name(path.name + ".sddl.txt")
    proc = subprocess.run(["icacls", str(path), "/save", str(sddl_file)], capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    text = sddl_file.read_bytes().decode("utf-16", errors="replace")
    sddl_file.unlink()
    return text


@pytest.mark.skipif(os.name != "nt" or shutil.which("icacls") is None, reason="Windows icacls only")
def test_spoofed_username_env_cannot_redirect_acl_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trustee = _user_trustee()
    monkeypatch.setenv("USERNAME", "*S-1-1-0")  # Everyone
    monkeypatch.setenv("USERDOMAIN", "")
    kp = generate_encryption_keypair(1)
    target = tmp_path / "k.json"
    try:
        kp.save(target)
    except KeyValidationError:
        # Failing closed is acceptable; nothing may be left behind.
        assert _temps(tmp_path) == []
        assert not target.exists()
        return
    sddl = _sddl(target)
    assert "S-1-1-0" not in sddl and ";;;WD)" not in sddl, sddl
    assert sddl.count("(A;") == 1 and f";;;{trustee})" in sddl, sddl


@pytest.mark.skipif(os.name != "nt" or shutil.which("icacls") is None, reason="Windows icacls only")
def test_open_stream_output_dacl_user_only_on_windows(tmp_path: Path) -> None:
    sender, rcpt, src, pt = _stream_fixture(tmp_path)
    pol = _policy()
    sealed = tmp_path / "s.pqe2"
    seal_stream(src, sealed, sender=sender, recipient=rcpt.public, chunk_size=4096, policy=pol)
    out = tmp_path / "out.bin"
    open_stream(sealed, out, recipient=rcpt, sender=sender.public, policy=pol)
    assert out.read_bytes() == pt
    sddl = _sddl(out)
    assert "D:P" in sddl and sddl.count("(A;") == 1 and f";;;{_user_trustee()})" in sddl, sddl


# ---------------------------------------------------------------------------
# Typed errors for hostile JSON key/vault files
# ---------------------------------------------------------------------------


def _write(p: Path, text: str) -> Path:
    p.write_text(text, encoding="utf-8")
    return p


def test_deeply_nested_json_typed(tmp_path: Path) -> None:
    deep = _write(tmp_path / "deep.json", "[" * 200_000 + "]" * 200_000)
    with pytest.raises(KeyValidationError):
        EncryptionKeyPair.load(deep)
    with pytest.raises(KeystoreError):
        load_vault(deep, STRONG_PW)


def test_huge_integer_json_typed(tmp_path: Path) -> None:
    big = _write(tmp_path / "big.json", '{"format":"pqenv-key-v1","suite_id":' + "9" * 5000 + "}")
    with pytest.raises(KeyValidationError):
        SigningPublicKey.load(big)
    with pytest.raises(KeystoreError):
        load_vault(big, STRONG_PW)


def test_oversize_files_rejected_before_parse(tmp_path: Path) -> None:
    # Otherwise-valid files padded past 1 MiB with JSON whitespace: must be refused by size.
    kp = generate_encryption_keypair(1)
    pad = " " * (2 * 1024 * 1024)
    huge_key = _write(tmp_path / "huge.json", kp.to_json() + pad)
    with pytest.raises(KeyValidationError, match="maximum size"):
        EncryptionKeyPair.load(huge_key)
    vault_path = tmp_path / "v.pqk"
    save_vault(kp, vault_path, STRONG_PW)
    huge_vault = _write(tmp_path / "huge.pqk", vault_path.read_text(encoding="utf-8") + pad)
    with pytest.raises(KeystoreError, match="maximum size"):
        load_vault(huge_vault, STRONG_PW)
    # Unpadded files still load.
    assert EncryptionKeyPair.load(_write(tmp_path / "ok.json", kp.to_json())).key_id == kp.key_id
    assert load_vault(vault_path, STRONG_PW).key_id == kp.key_id


def test_duplicate_json_keys_rejected(tmp_path: Path) -> None:
    kp = generate_encryption_keypair(1)
    text = kp.public.to_json()
    dup = text.replace('"kind": "public"', '"kind": "public", "kind": "public"', 1)
    assert dup != text
    with pytest.raises(KeyValidationError):
        EncryptionPublicKey.load(_write(tmp_path / "dup.json", dup))
    vault_path = tmp_path / "v.pqk"
    save_vault(kp, vault_path, STRONG_PW)
    vtext = vault_path.read_text(encoding="utf-8")
    vdup = vtext.replace('"role": "encrypt"', '"role": "encrypt", "role": "encrypt"', 1)
    assert vdup != vtext
    with pytest.raises(KeystoreError):
        load_vault(_write(tmp_path / "vdup.pqk", vdup), STRONG_PW)


# ---------------------------------------------------------------------------
# Input types and size bound before copy
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def keys1() -> tuple[SigningKeyPair, EncryptionKeyPair]:
    return generate_signing_keypair(1), generate_encryption_keypair(1)


@pytest.mark.parametrize("bad_ctx", [5, 10**4, [1, 2], 1.5])
def test_non_bytes_context_rejected(keys1: Any, bad_ctx: Any, tmp_path: Path) -> None:
    sk, ek = keys1
    pol = _policy()
    with pytest.raises(EnvelopeFormatError):
        seal_envelope(b"x", sender=sk, recipient=ek.public, context=bad_ctx, policy=pol)
    env = seal_envelope(b"x", sender=sk, recipient=ek.public, context=b"", policy=pol)
    with pytest.raises(EnvelopeFormatError):
        open_envelope(env, recipient=ek, sender=sk.public, expected_context=bad_ctx, policy=pol)
    src = tmp_path / "in.bin"
    src.write_bytes(b"y")
    with pytest.raises(EnvelopeFormatError):
        seal_stream(src, tmp_path / "o.pqe2", sender=sk, recipient=ek.public, context=bad_ctx, policy=pol)
    assert _temps(tmp_path) == []


def test_lone_surrogate_context_typed(keys1: Any) -> None:
    sk, ek = keys1
    with pytest.raises(EnvelopeFormatError):
        seal_envelope(b"x", sender=sk, recipient=ek.public, context="bad\ud800", policy=_policy())


def test_bytes_like_context_and_plaintext_still_accepted(keys1: Any) -> None:
    sk, ek = keys1
    pol = _policy()
    env = seal_envelope(bytearray(b"pt"), sender=sk, recipient=ek.public, context=bytearray(b"c"), policy=pol)  # type: ignore[arg-type]
    pt, info = open_envelope(env, recipient=ek, sender=sk.public, expected_context=memoryview(b"c"), policy=pol)  # type: ignore[arg-type]
    assert pt == b"pt" and info.context == b"c"
    env2 = seal_envelope(memoryview(b"pt2"), sender=sk, recipient=ek.public, context="c", policy=pol)  # type: ignore[arg-type]
    assert open_envelope(env2, recipient=ek, sender=sk.public, expected_context="c", policy=pol)[0] == b"pt2"


def test_non_bytes_plaintext_typed(keys1: Any) -> None:
    sk, ek = keys1
    with pytest.raises(EnvelopeFormatError):
        seal_envelope("str-plaintext", sender=sk, recipient=ek.public, policy=_policy())  # type: ignore[arg-type]


class _LyingBytearray(bytearray):
    """Claims a huge length: the size cap must be checked on the input, before copying."""

    def __len__(self) -> int:
        return 1 << 40


def test_size_cap_checked_before_copy() -> None:
    with pytest.raises(EnvelopeFormatError, match="max_bytes"):
        _parse_envelope(_LyingBytearray(b"PQEV1\x00" + b"\x00" * 100))  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Cleanup never touches a file this call did not create, nor follows links
# ---------------------------------------------------------------------------


def test_failure_before_temp_creation_touches_no_foreign_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sender = generate_signing_keypair(1)
    wrong_sender = generate_signing_keypair(1)
    rcpt = generate_encryption_keypair(1)
    pol = _policy()
    src = tmp_path / "in.bin"
    src.write_bytes(b"z" * 100)
    sealed = tmp_path / "s.pqe2"
    seal_stream(src, sealed, sender=sender, recipient=rcpt.public, policy=pol)
    monkeypatch.setattr(secrets, "token_hex", lambda n=None: "aaaaaaaaaaaa")
    foreign = tmp_path / f".out.bin.tmp.{os.getpid()}.aaaaaaaaaaaa.pqtmp"
    foreign.write_bytes(b"ANOTHER-PROCESS-DATA")
    with pytest.raises(AuthenticationError):
        open_stream(sealed, tmp_path / "out.bin", recipient=rcpt, sender=wrong_sender.public, policy=pol)
    assert foreign.read_bytes() == b"ANOTHER-PROCESS-DATA"


def test_cleanup_does_not_follow_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"IMPORTANT")
    probe = tmp_path / "probe_link"
    try:
        os.symlink(victim, probe)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this host")
    probe.unlink()
    sender, rcpt, src, _ = _stream_fixture(tmp_path)
    pol = _policy()
    sealed = tmp_path / "s.pqe2"
    seal_stream(src, sealed, sender=sender, recipient=rcpt.public, chunk_size=4096, policy=pol)
    real_make = make_aead
    holder: dict[str, Path] = {}

    class _SwapThenFail(_InterruptingAead):
        def decrypt(self, nonce: bytes, data: bytes, aad: bytes) -> bytes:
            self._n += 1
            if self._n == 2:
                tmp = next(p for p in tmp_path.iterdir() if p.name.endswith(".pqtmp"))
                holder["tmp"] = tmp
                # Attacker replaces the temp path with a link to a victim file.
                os.replace(tmp, tmp_path / "moved_tmp")
                os.symlink(victim, tmp)
                raise OSError("simulated failure after swap")
            out: bytes = self._inner.decrypt(nonce, data, aad)
            return out

    monkeypatch.setattr(stm, "make_aead", lambda suite, key: _SwapThenFail(real_make(suite, key), "decrypt", 0))
    with pytest.raises(OSError):
        open_stream(sealed, tmp_path / "out.bin", recipient=rcpt, sender=sender.public, policy=pol)
    assert victim.read_bytes() == b"IMPORTANT"


# ---------------------------------------------------------------------------
# fsync before atomic replace in every secret writer
# ---------------------------------------------------------------------------


def test_fsync_precedes_replace_in_all_writers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []
    real_fsync = os.fsync
    real_replace = os.replace

    def fsync_spy(fd: int) -> None:
        events.append("fsync")
        real_fsync(fd)

    def replace_spy(a: Any, b: Any) -> None:
        events.append("replace")
        real_replace(a, b)

    monkeypatch.setattr(ksm, "_fsync", fsync_spy)
    monkeypatch.setattr(os, "replace", replace_spy)
    sender, rcpt, src, _ = _stream_fixture(tmp_path)
    pol = _policy()
    for action in (
        lambda: rcpt.save(tmp_path / "k.json"),
        lambda: save_vault(rcpt, tmp_path / "v.pqk", STRONG_PW),
        lambda: seal_stream(src, tmp_path / "s.pqe2", sender=sender, recipient=rcpt.public, policy=pol),
        lambda: open_stream(tmp_path / "s.pqe2", tmp_path / "o.bin", recipient=rcpt, sender=sender.public, policy=pol),
    ):
        events.clear()
        action()
        assert events == ["fsync", "replace"], events


# ---------------------------------------------------------------------------
# No plaintext copy made only to be "wiped"
# ---------------------------------------------------------------------------


def test_open_stream_makes_no_plaintext_copy_for_wiping() -> None:
    src = inspect.getsource(stm.open_stream)
    assert "bytearray(pt_chunk)" not in src
    assert "bytearray(aead_key)" not in src


# ---------------------------------------------------------------------------
# Stale temp discovery helper (report-only; it never deletes files)
# ---------------------------------------------------------------------------


def test_find_stale_secret_temp_files(tmp_path: Path) -> None:
    (tmp_path / ".a.bin.tmp.1.abcdefabcdef.pqtmp").write_bytes(b"x")
    (tmp_path / ".k.json.tmp.2.0123456789ab.pqktmp").write_bytes(b"y")
    (tmp_path / "normal.pqtmp.txt").write_bytes(b"z")
    (tmp_path / "dir.pqtmp").mkdir()
    found = ksm.find_stale_secret_temp_files(tmp_path)
    assert sorted(p.name for p in found) == [
        ".a.bin.tmp.1.abcdefabcdef.pqtmp",
        ".k.json.tmp.2.0123456789ab.pqktmp",
    ]
    # Report-only: nothing deleted.
    assert (tmp_path / ".a.bin.tmp.1.abcdefabcdef.pqtmp").exists()


# ---------------------------------------------------------------------------
# Known-answer replay of the v2 vectors (0x0004 PQEV1 + all PQEV2 streams)
# ---------------------------------------------------------------------------


def test_synthetic_test_vectors_v2_open_and_verify(tmp_path: Path) -> None:
    data = json.loads((VEC_DIR / "test_vectors_v2.json").read_text(encoding="utf-8"))
    assert data["format"] == "pqenv-test-vectors-v2"
    keys_by_suite: dict[str, tuple[SigningKeyPair, EncryptionKeyPair]] = {}
    for vec in data["pqev1_vectors"]:
        sk = SigningKeyPair.from_dict(vec["sender_private_synthetic"])
        ek = EncryptionKeyPair.from_dict(vec["recipient_private_synthetic"])
        keys_by_suite[vec["suite_id"]] = (sk, ek)
        env = base64.b64decode(vec["envelope_b64"])
        assert hashlib.sha3_256(env).hexdigest() == vec["envelope_sha3_256"]
        pt, info = open_envelope(
            env, recipient=ek, sender=sk.public, expected_context=vec["context"], policy=_policy("vec")
        )
        assert pt == base64.b64decode(vec["plaintext_b64"])
        assert info.total_bytes == vec["envelope_len"]
    assert set(keys_by_suite) == {"0x0001", "0x0002", "0x0003", "0x0004"}
    stream_payload = b"PQEV2-CHUNK-" * 600
    for svec in data["pqev2_stream_vectors"]:
        sk, ek = keys_by_suite[svec["suite_id"]]
        sp = tmp_path / f"{svec['suite_id']}.pqe2"
        sp.write_bytes(base64.b64decode(svec["stream_b64"]))
        out = tmp_path / f"{svec['suite_id']}.out"
        info2 = open_stream(
            sp, out, recipient=ek, sender=sk.public, expected_context="pqenv-v2-vector-channel",
            policy=_policy("vec"), now_utc=1_760_000_010,
        )
        assert out.read_bytes() == stream_payload
        assert len(stream_payload) == svec["plaintext_bytes"]
        assert info2.header_hash.hex() == svec["header_hash_hex"]
        assert info2.body_digest.hex() == svec["body_digest_hex"]
        assert info2.chunk_count == svec["chunk_count"]


def test_v1_vectors_still_verify() -> None:
    data = json.loads((VEC_DIR / "test_vectors_v1.json").read_text(encoding="utf-8"))
    assert data["vectors"], "no v1 vectors"
    # Full replay lives in tests/test_pqenv.py; here only assert the file is intact JSON.
    assert data["format"] == "pqenv-test-vectors-v1"


def test_typed_error_hierarchy_unchanged() -> None:
    for cls in (KeyValidationError, KeystoreError, EnvelopeFormatError, AuthenticationError):
        assert issubclass(cls, PQEnvError)
    assert callable(inspect_envelope)  # imported public API still present
