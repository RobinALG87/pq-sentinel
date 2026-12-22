# SPDX-License-Identifier: Apache-2.0
"""Regression tests for vault and key-file hygiene.

Covers the hardened behavior in `pqenv/keystore.py` (pqenv-vault-v2) and
`pqenv/keys.py` (atomic + ACL-hardened plaintext saves, strict parsing):

- v2 AAD binds pk_pq / pk_cl / canonical suite_name: metadata deletion and
  forgery are rejected.
- Legacy pqenv-vault-v1 loads require unconditional pk/suite consistency and
  emit an explicit legacy warning; deletion/forgery never silently accepted.
- Bounded passphrase policy at seal time (empty/whitespace/common/repeated-char/
  min/max). The threshold is a project default pending external review — NOT a
  NIST claim.
- Strict canonical base64url, integer-only KDF params, typed errors for lone
  surrogates / JSON / UTF-8 failures, path-free client-facing errors.
- Atomic temp+replace saves with exclusive temp creation, restrictive ACL
  (mocked + real icacls/SDDL verification on Windows), temp cleanup and target
  preservation on failure.
- One canonical seal-time passphrase policy for str and bytes — strict UTF-8
  decode (fail closed, blocklist never skipped), minimum measured in bytes,
  code-point repeat check, blocklist parity.
- The restrictive ACL is applied to the O_EXCL temp file immediately after
  creation and BEFORE any payload bytes are written (spy + ordering-timeline
  regressions).

Test semantics: every test asserts the SECURE property; PASS = control held.
Argon2id operations are bounded (~22 total, each ~64 MiB x 3 iterations) by
reusing module-scoped sealed-vault fixtures. All keys and passphrases are
freshly generated synthetic values; no real credentials, no network, no shell.
"""

from __future__ import annotations

import base64
import copy
import csv
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import types
import warnings
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

import pqenv.keys as ksm
import pqenv.keystore as ks
from pqenv.errors import KeyValidationError, KeystoreError
from pqenv.keys import (
    EncryptionKeyPair,
    SigningKeyPair,
    generate_encryption_keypair,
    generate_signing_keypair,
    wipe_bytes,
)
from pqenv.keystore import (
    MAX_PASSPHRASE_BYTES,
    MIN_PASSPHRASE_BYTES,
    VAULT_FORMAT,
    change_vault_passphrase,
    load_key_from_vault,
    load_vault,
    save_vault,
    seal_key_to_vault,
)
from pqenv.suites import SUITE_BY_ID

# Strong synthetic passphrases (>= 12 chars, not blocklisted, not single-repeat).
STRONG_PW = "key-synth-Str0ng-Passphrase!7f3a9c2b"
STRONG_PW_B = "key-synth-0ther-Str0ng-Passphrase!51d8e4a7"

_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _noncanonical_variant(s: str) -> str:
    """Flip pad bits of the final quantum: decodes to the same bytes but is not
    the canonical re-encoding (must be rejected by strict canonical decoding)."""
    decoded = base64.urlsafe_b64decode(s)
    rem = len(decoded) % 3
    assert rem != 0, "test helper requires pad bits (len % 3 != 0)"
    i = len(s.rstrip("=")) - 1
    idx = _B64_ALPHABET.index(s[i])
    new_idx = idx | 1  # set a pad bit; decoder ignores pad bits
    assert new_idx != idx
    variant = s[:i] + _B64_ALPHABET[new_idx] + s[i + 1 :]
    assert base64.urlsafe_b64decode(variant) == decoded  # same bytes...
    assert _b64e(decoded) != variant  # ...but non-canonical encoding
    return variant


def _seal_v1_legacy(kp: EncryptionKeyPair | SigningKeyPair, passphrase: str) -> dict[str, Any]:
    """Reconstruct a genuine `pqenv-vault-v1` vault (legacy AAD without pk/suite_name)
    exactly as the pre-hardening keystore.py sealed it, for legacy-load tests."""
    role = "encrypt" if isinstance(kp, EncryptionKeyPair) else "sign"
    suite_id = int(kp.suite.suite_id)
    salt = os.urandom(16)
    nonce = os.urandom(12)
    aad = f"pqenv-vault-v1|suite={suite_id}|role={role}|key_id={kp.key_id_hex}".encode("utf-8")
    kdf = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536)
    kek = kdf.derive(passphrase.encode("utf-8"))
    pt = json.dumps(kp.to_dict(), sort_keys=True).encode("utf-8")
    ct = AESGCM(kek).encrypt(nonce, pt, aad)
    return {
        "format": "pqenv-vault-v1",
        "kdf": {"name": "argon2id", "memory_cost": 65536, "lanes": 4, "iterations": 3, "salt": _b64e(salt)},
        "cipher": {"name": "AES-256-GCM", "nonce": _b64e(nonce)},
        "suite_id": suite_id,
        "suite_name": kp.suite.name,
        "role": role,
        "key_id": kp.key_id_hex,
        "pk_pq": _b64e(kp.public.pk_pq),
        "pk_cl": _b64e(kp.public.pk_cl),
        "ciphertext": _b64e(ct),
    }


@pytest.fixture(scope="module")
def enc_kp() -> EncryptionKeyPair:
    return generate_encryption_keypair(1)


@pytest.fixture(scope="module")
def sign_kp() -> SigningKeyPair:
    return generate_signing_keypair(1)


@pytest.fixture(scope="module")
def other_kp() -> EncryptionKeyPair:
    return generate_encryption_keypair(1)


@pytest.fixture(scope="module")
def vault_v2(enc_kp: EncryptionKeyPair) -> dict[str, Any]:
    """Module-scoped v2 vault (1 Argon2id op) reused via deepcopy."""
    return seal_key_to_vault(enc_kp, STRONG_PW)


@pytest.fixture(scope="module")
def vault_v2_b(other_kp: EncryptionKeyPair) -> dict[str, Any]:
    """Second v2 vault under the same passphrase (1 Argon2id op) for substitution tests."""
    return seal_key_to_vault(other_kp, STRONG_PW)


@pytest.fixture(scope="module")
def vault_v1(enc_kp: EncryptionKeyPair) -> dict[str, Any]:
    """Genuine legacy v1 vault (1 Argon2id op) for legacy-load tests."""
    return _seal_v1_legacy(enc_kp, STRONG_PW)


# ---------------------------------------------------------------------------
# 1. v2 format, AAD binding of pk_pq / pk_cl / canonical suite_name
# ---------------------------------------------------------------------------

def test_v2_seal_format_and_roundtrip(vault_v2: dict[str, Any], enc_kp: EncryptionKeyPair) -> None:
    assert vault_v2["format"] == "pqenv-vault-v2"
    assert VAULT_FORMAT == "pqenv-vault-v2"
    assert vault_v2["suite_name"] == SUITE_BY_ID[vault_v2["suite_id"]].name
    assert isinstance(vault_v2["pk_pq"], str) and isinstance(vault_v2["pk_cl"], str)
    blob = json.dumps(vault_v2)
    assert "seed_pq" not in blob and _b64e(enc_kp.seed_pq) not in blob
    loaded = load_key_from_vault(copy.deepcopy(vault_v2), STRONG_PW)
    assert loaded.key_id_hex == enc_kp.key_id_hex


def test_v2_pk_metadata_deletion_rejected(vault_v2: dict[str, Any]) -> None:
    """Deleting pk_pq/pk_cl (or suite_name) must be rejected."""
    for fields in (("pk_pq",), ("pk_cl",), ("pk_pq", "pk_cl"), ("suite_name",)):
        v = copy.deepcopy(vault_v2)
        for f in fields:
            del v[f]
        with pytest.raises(KeystoreError):
            load_key_from_vault(v, STRONG_PW)


def test_v2_suite_name_forgery_rejected(vault_v2: dict[str, Any]) -> None:
    """A forged outer suite_name must be rejected."""
    v = copy.deepcopy(vault_v2)
    v["suite_name"] = "attacker-forged-suite-name"
    with pytest.raises(KeystoreError, match="suite_name"):
        load_key_from_vault(v, STRONG_PW)


def test_v2_pk_forgery_detected_by_aad(vault_v2: dict[str, Any], other_kp: EncryptionKeyPair) -> None:
    """Swapping in another key's pk values breaks the AAD."""
    v = copy.deepcopy(vault_v2)
    v["pk_pq"] = _b64e(other_kp.public.pk_pq)
    with pytest.raises(KeystoreError, match="pk_pq"):
        load_key_from_vault(v, STRONG_PW)
    v = copy.deepcopy(vault_v2)
    v["pk_cl"] = _b64e(other_kp.public.pk_cl)
    with pytest.raises(KeystoreError, match="pk_cl"):
        load_key_from_vault(v, STRONG_PW)


def test_v2_suite_id_is_authority(vault_v2: dict[str, Any]) -> None:
    """suite_name derives from suite_id: a *consistent* forgery (suite_id + the
    matching canonical name) still fails because suite_id is AAD-bound."""
    v = copy.deepcopy(vault_v2)
    v["suite_id"] = 2
    v["suite_name"] = SUITE_BY_ID[2].name  # internally consistent lie
    with pytest.raises(KeystoreError):
        load_key_from_vault(v, STRONG_PW)


def test_v2_cross_key_substitution_rejected(
    vault_v2: dict[str, Any], vault_v2_b: dict[str, Any]
) -> None:
    """Vault A metadata + vault B kdf/cipher/ciphertext (same passphrase) fails."""
    v = copy.deepcopy(vault_v2)
    v["kdf"] = copy.deepcopy(vault_v2_b["kdf"])
    v["cipher"] = copy.deepcopy(vault_v2_b["cipher"])
    v["ciphertext"] = vault_v2_b["ciphertext"]
    with pytest.raises(KeystoreError):
        load_key_from_vault(v, STRONG_PW)


# ---------------------------------------------------------------------------
# 2. Legacy pqenv-vault-v1 loads: unconditional consistency + explicit warning
# ---------------------------------------------------------------------------

def test_legacy_v1_load_warns_and_roundtrips(
    vault_v1: dict[str, Any], enc_kp: EncryptionKeyPair
) -> None:
    with pytest.warns(UserWarning, match="pqenv-vault-v1"):
        loaded = load_key_from_vault(copy.deepcopy(vault_v1), STRONG_PW)
    assert loaded.key_id_hex == enc_kp.key_id_hex


def test_legacy_v1_pk_deletion_rejected(vault_v1: dict[str, Any]) -> None:
    """V1 loads never silently accept pk-metadata deletion."""
    v = copy.deepcopy(vault_v1)
    del v["pk_pq"]
    del v["pk_cl"]
    with pytest.raises(KeystoreError):
        load_key_from_vault(v, STRONG_PW)


def test_legacy_v1_pk_forgery_rejected(vault_v1: dict[str, Any], other_kp: EncryptionKeyPair) -> None:
    """V1 AAD does not bind pk, so the unconditional post-decrypt comparison must
    catch the forgery (this is the v1 hardening required by D8). The legacy
    warning is emitted on successful v1 loads only; the forgery fails closed
    with a typed error before any key material is returned."""
    v = copy.deepcopy(vault_v1)
    v["pk_pq"] = _b64e(other_kp.public.pk_pq)
    with pytest.raises(KeystoreError, match="pk_pq"):
        load_key_from_vault(v, STRONG_PW)


def test_legacy_v1_suite_name_forgery_rejected(vault_v1: dict[str, Any]) -> None:
    v = copy.deepcopy(vault_v1)
    v["suite_name"] = "attacker-forged-suite-name"
    with pytest.raises(KeystoreError, match="suite_name"):
        load_key_from_vault(v, STRONG_PW)


def test_v1_to_v2_migration_via_change_passphrase(
    vault_v1: dict[str, Any], enc_kp: EncryptionKeyPair, tmp_path: Path
) -> None:
    """change_vault_passphrase migrates a v1 file to v2 (with legacy warning)."""
    p = tmp_path / "legacy.pqk"
    p.write_text(json.dumps(vault_v1), encoding="utf-8")
    with pytest.warns(UserWarning, match="pqenv-vault-v1"):
        change_vault_passphrase(p, STRONG_PW, STRONG_PW_B)
    new_data = json.loads(p.read_text(encoding="utf-8"))
    assert new_data["format"] == "pqenv-vault-v2"
    # v2 loads are warning-free:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        loaded = load_vault(p, STRONG_PW_B)
    assert loaded.key_id_hex == enc_kp.key_id_hex


# ---------------------------------------------------------------------------
# 3. Bounded passphrase policy (seal time; E0 threshold, not a NIST claim)
# ---------------------------------------------------------------------------

WEAK_PASSPHRASES = [
    "",
    "   ",
    "\t\n",
    "            ",  # 12 spaces: whitespace-only path (passes min length)
    "a",
    "short",
    "password123",
    "password1234",
    "PassWord1234",  # blocklist is case-insensitive
    "letmein",
    "letmein123",
    "12345678",
    "123456789012",
    "aaaaaaaaaaaa",  # single repeated character
    "p@ssw0rd123",
    "qwertyuiop",
]


@pytest.mark.parametrize("weak", WEAK_PASSPHRASES)
def test_weak_passphrase_rejected_at_seal(enc_kp: EncryptionKeyPair, weak: str) -> None:
    with pytest.raises(KeystoreError):
        seal_key_to_vault(enc_kp, weak)


@pytest.mark.parametrize("weak", [b"", b"   ", b"short", b"password1234", b"aaaaaaaaaaaa"])
def test_weak_bytes_passphrase_rejected_at_seal(enc_kp: EncryptionKeyPair, weak: bytes) -> None:
    with pytest.raises(KeystoreError):
        seal_key_to_vault(enc_kp, weak)


def test_passphrase_length_boundaries(enc_kp: EncryptionKeyPair) -> None:
    # below minimum: rejected before any KDF work. The minimum is measured in
    # BYTES, identically for the str and bytes APIs (one canonical policy).
    with pytest.raises(KeystoreError, match="at least"):
        seal_key_to_vault(enc_kp, "x7Qq9#mZ2vL")  # 11 bytes
    with pytest.raises(KeystoreError, match="at least"):
        seal_key_to_vault(enc_kp, b"x7Qq9#mZ2vL")  # 11 bytes via the bytes API
    # exactly at minimum: accepted via both APIs
    vault = seal_key_to_vault(enc_kp, "x7Qq9#mZ2vL8")  # 12 bytes
    assert vault["format"] == "pqenv-vault-v2"
    vault_b = seal_key_to_vault(enc_kp, b"x7Qq9#mZ2vL8")  # 12 bytes via bytes API
    assert vault_b["format"] == "pqenv-vault-v2"
    assert MIN_PASSPHRASE_BYTES == 12
    # above maximum byte bound: rejected before any KDF work
    with pytest.raises(KeystoreError, match="maximum"):
        seal_key_to_vault(enc_kp, "A" * (MAX_PASSPHRASE_BYTES + 1))
    # exactly at maximum: accepted
    base = "Correct-Horse-Battery-Staple-9!"
    max_pw = (base * (MAX_PASSPHRASE_BYTES // len(base) + 1))[:MAX_PASSPHRASE_BYTES]
    assert len(max_pw.encode("utf-8")) == MAX_PASSPHRASE_BYTES
    vault = seal_key_to_vault(enc_kp, max_pw)
    assert vault["format"] == "pqenv-vault-v2"


def test_load_rejects_oversized_passphrase(vault_v2: dict[str, Any]) -> None:
    """Load-time bound (DoS, G-02): oversized KDF input rejected before Argon2id."""
    with pytest.raises(KeystoreError, match="maximum"):
        load_key_from_vault(copy.deepcopy(vault_v2), "A" * (MAX_PASSPHRASE_BYTES + 1))


def test_load_does_not_enforce_seal_policy(vault_v2: dict[str, Any]) -> None:
    """Documented asymmetry: loads enforce only the max bound, so legacy vaults
    sealed under the old policy remain openable; a short wrong passphrase fails
    at decryption, not at a policy check."""
    with pytest.raises(KeystoreError, match="decryption failed"):
        load_key_from_vault(copy.deepcopy(vault_v2), "abcde")


def test_change_passphrase_enforces_policy_on_new(
    enc_kp: EncryptionKeyPair, tmp_path: Path
) -> None:
    """Rotation cannot weaken the vault: weak new passphrase rejected, file unchanged."""
    p = tmp_path / "v.pqk"
    save_vault(enc_kp, p, STRONG_PW)
    before = p.read_bytes()
    with pytest.raises(KeystoreError):
        change_vault_passphrase(p, STRONG_PW, "password1234")
    assert p.read_bytes() == before


# ---------------------------------------------------------------------------
# 4. Typed errors and path-free client-facing messages
# ---------------------------------------------------------------------------

def test_typed_error_lone_surrogate(enc_kp: EncryptionKeyPair, vault_v2: dict[str, Any]) -> None:
    """Lone surrogates raise typed KeystoreError, never raw
    UnicodeEncodeError, and the message leaks no passphrase material."""
    canary = "lsc-canary-\ud800-tail"
    with pytest.raises(KeystoreError) as excinfo:
        seal_key_to_vault(enc_kp, canary)
    assert not isinstance(excinfo.value, UnicodeEncodeError)
    assert "lsc-canary" not in str(excinfo.value) and "tail" not in str(excinfo.value)
    with pytest.raises(KeystoreError) as excinfo2:
        load_key_from_vault(copy.deepcopy(vault_v2), canary)
    assert not isinstance(excinfo2.value, UnicodeEncodeError)


def test_load_vault_errors_typed_and_path_free(tmp_path: Path) -> None:
    """No absolute path in client-facing vault errors."""
    missing = tmp_path / "does_not_exist.pqk"
    with pytest.raises(KeystoreError) as excinfo:
        load_vault(missing, STRONG_PW)
    msg = str(excinfo.value)
    assert str(tmp_path) not in msg and "does_not_exist" not in msg

    bad_utf8 = tmp_path / "bad_utf8.pqk"
    bad_utf8.write_bytes(b"\xff\xfe\x00invalid")
    with pytest.raises(KeystoreError, match="UTF-8"):
        load_vault(bad_utf8, STRONG_PW)

    bad_json = tmp_path / "bad_json.pqk"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(KeystoreError, match="JSON"):
        load_vault(bad_json, STRONG_PW)

    with pytest.raises(KeystoreError, match="JSON object"):
        load_key_from_vault(["not", "a", "dict"], STRONG_PW)  # type: ignore[arg-type]

    with pytest.raises(KeystoreError, match="Unsupported vault format"):
        load_key_from_vault({"format": "pqenv-vault-v9"}, STRONG_PW)


def test_key_file_errors_typed_and_path_free(enc_kp: EncryptionKeyPair, tmp_path: Path) -> None:
    """keys.py load/from_dict raise KeyValidationError (not raw KeyError/ValueError/
    AttributeError) and never disclose absolute paths."""
    missing = tmp_path / "nope.key.json"
    with pytest.raises(KeyValidationError) as excinfo:
        SigningKeyPair.load(missing)
    assert str(tmp_path) not in str(excinfo.value)

    bad_json = tmp_path / "bad.key.json"
    bad_json.write_text("{oops", encoding="utf-8")
    with pytest.raises(KeyValidationError, match="JSON"):
        EncryptionKeyPair.load(bad_json)

    with pytest.raises(KeyValidationError, match="JSON object"):
        EncryptionKeyPair.from_dict([1, 2, 3])  # type: ignore[arg-type]

    d = enc_kp.to_dict()
    del d["suite_id"]
    with pytest.raises(KeyValidationError, match="suite_id"):
        EncryptionKeyPair.from_dict(d)

    d = enc_kp.to_dict()
    d["suite_id"] = True
    with pytest.raises(KeyValidationError, match="integer"):
        EncryptionKeyPair.from_dict(d)

    d = enc_kp.to_dict()
    d["key_id"] = "not-hex"
    with pytest.raises(KeyValidationError, match="key_id"):
        EncryptionKeyPair.from_dict(d)

    d = enc_kp.to_dict()
    del d["seed_pq"]
    with pytest.raises(KeyValidationError, match="seed_pq"):
        EncryptionKeyPair.from_dict(d)


# ---------------------------------------------------------------------------
# 5. Strict canonical base64url and integer-only KDF parameters
# ---------------------------------------------------------------------------

def test_canonical_base64url_enforced(vault_v2: dict[str, Any], enc_kp: EncryptionKeyPair) -> None:
    """Non-alphabet characters and non-canonical pad-bit
    encodings are rejected (previously decoded identically)."""
    v = copy.deepcopy(vault_v2)
    ct = v["ciphertext"]
    v["ciphertext"] = ct[:10] + "!" + ct[10:]
    with pytest.raises(KeystoreError, match="base64url"):
        load_key_from_vault(v, STRONG_PW)

    v = copy.deepcopy(vault_v2)
    v["kdf"]["salt"] = _noncanonical_variant(v["kdf"]["salt"])
    with pytest.raises(KeystoreError, match="canonical"):
        load_key_from_vault(v, STRONG_PW)

    v = copy.deepcopy(vault_v2)
    v["ciphertext"] = "é" + v["ciphertext"][1:]
    with pytest.raises(KeystoreError, match="base64url"):
        load_key_from_vault(v, STRONG_PW)

    # keys.py applies the same strictness to key files:
    d = enc_kp.to_dict()
    d["seed_pq"] = _noncanonical_variant(d["seed_pq"])
    with pytest.raises(KeyValidationError, match="canonical"):
        EncryptionKeyPair.from_dict(d)


def test_kdf_params_integer_only(vault_v2: dict[str, Any]) -> None:
    """JSON floats/bools/strings no longer pass KDF validation."""
    v = copy.deepcopy(vault_v2)
    v["kdf"]["memory_cost"] = 65536.0
    with pytest.raises(KeystoreError, match="integer"):
        load_key_from_vault(v, STRONG_PW)

    v = copy.deepcopy(vault_v2)
    v["kdf"]["iterations"] = True
    with pytest.raises(KeystoreError, match="integer"):
        load_key_from_vault(v, STRONG_PW)

    v = copy.deepcopy(vault_v2)
    v["kdf"]["lanes"] = "4"
    with pytest.raises(KeystoreError, match="integer"):
        load_key_from_vault(v, STRONG_PW)


# ---------------------------------------------------------------------------
# 6. Atomic save: failure cleanup, target preservation, ACL behavior
# ---------------------------------------------------------------------------

def test_save_vault_midwrite_failure_cleans_temp(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disk error mid-write: temp unlinked, pre-existing target preserved."""
    target = tmp_path / "v.pqk"
    target.write_bytes(b"ORIGINAL-CONTENT")
    real_write = os.write
    calls = {"n": 0}

    def failing_write(fd: int, data: bytes) -> int:
        calls["n"] += 1
        if calls["n"] == 1:
            half = max(1, len(data) // 2)
            return real_write(fd, data[:half])
        raise OSError("simulated mid-write disk failure")

    shim = types.SimpleNamespace(
        urandom=os.urandom, getpid=os.getpid, open=os.open,
        write=failing_write, close=os.close, replace=os.replace,
    )
    monkeypatch.setattr(ks, "os", shim)
    with pytest.raises(OSError):
        ks.save_vault(enc_kp, target, STRONG_PW)
    assert target.read_bytes() == b"ORIGINAL-CONTENT"
    assert not list(tmp_path.glob("*.pqktmp")), "temp file left behind after failure"


def test_keys_save_midwrite_failure_cleans_temp(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plaintext key save() is atomic; mid-write failure cleans
    the temp file and preserves a pre-existing target."""
    target = tmp_path / "k.enc.key.json"
    target.write_bytes(b"ORIGINAL-CONTENT")
    real_write = os.write
    calls = {"n": 0}

    def failing_write(fd: int, data: bytes) -> int:
        calls["n"] += 1
        if calls["n"] == 1:
            return real_write(fd, data[: max(1, len(data) // 2)])
        raise OSError("simulated mid-write disk failure")

    shim = types.SimpleNamespace(
        urandom=os.urandom, getpid=os.getpid, open=os.open,
        write=failing_write, close=os.close, replace=os.replace,
        # Ordering: the restrictive ACL runs BEFORE the write loop, so
        # the real _apply_restrictive_acl (which reads os.environ for the Windows
        # user spec) is reached in this test; provide the real environ. All
        # assertions of this test are unchanged.
        environ=os.environ, chmod=os.chmod,
    )
    monkeypatch.setattr(ksm, "os", shim)
    with pytest.raises(OSError):
        enc_kp.save(target)
    assert target.read_bytes() == b"ORIGINAL-CONTENT"
    assert not list(tmp_path.glob("*.pqktmp")), "temp file left behind after failure"


def test_save_vault_applies_acl_before_replace(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """save_vault invokes the restrictive-ACL helper on the temp file (before
    the atomic replace), so the target carries the restrictive DACL."""
    calls: list[Path] = []

    def recording_acl(path: Path) -> None:
        calls.append(path)

    monkeypatch.setattr(ks, "_apply_restrictive_acl", recording_acl)
    target = tmp_path / "v.pqk"
    ks.save_vault(enc_kp, target, STRONG_PW)
    assert target.exists()
    assert len(calls) == 1
    assert calls[0].name.endswith(".pqktmp")
    assert not list(tmp_path.glob("*.pqktmp"))


def test_acl_failure_fails_closed_save_vault(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the restrictive ACL cannot be applied, save_vault fails closed
    (KeystoreError), cleans the temp file, and preserves any existing target."""
    target = tmp_path / "v.pqk"
    target.write_bytes(b"ORIGINAL-CONTENT")

    def raising_acl(path: Path) -> None:
        raise KeyValidationError("simulated ACL failure")

    monkeypatch.setattr(ks, "_apply_restrictive_acl", raising_acl)
    with pytest.raises(KeystoreError, match="ACL"):
        ks.save_vault(enc_kp, target, STRONG_PW)
    assert target.read_bytes() == b"ORIGINAL-CONTENT"
    assert not list(tmp_path.glob("*.pqktmp"))


def test_acl_failure_fails_closed_keys_save(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same fail-closed behavior for plaintext key saves."""
    target = tmp_path / "k.enc.key.json"
    target.write_bytes(b"ORIGINAL-CONTENT")

    def raising_acl(path: Path) -> None:
        raise KeyValidationError("simulated ACL failure")

    monkeypatch.setattr(ksm, "_apply_restrictive_acl", raising_acl)
    with pytest.raises(KeyValidationError, match="ACL"):
        enc_kp.save(target)
    assert target.read_bytes() == b"ORIGINAL-CONTENT"
    assert not list(tmp_path.glob("*.pqktmp"))


def test_acl_windows_invocation_mock(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows branch invokes icacls without a shell: inheritance disabled and
    only the current user granted full control."""
    monkeypatch.setattr(ksm, "_PLATFORM", "nt")
    if sys.platform != "win32":
        monkeypatch.setenv("USERNAME", "alice")  # no process token to read off Windows
    captured: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        captured.append(list(args))
        assert kwargs.get("shell") in (None, False)
        return subprocess.CompletedProcess(args, 0, b"", b"")

    # pqenv.keys.subprocess IS the global subprocess module; patching it here
    # (restored by monkeypatch) intercepts the icacls invocation.
    monkeypatch.setattr(subprocess, "run", fake_run)
    target = tmp_path / "k.enc.key.json"
    enc_kp.save(target)
    assert target.exists()
    assert len(captured) == 1
    args = captured[0]
    assert args[0] == "icacls"
    assert "/inheritance:r" in args
    grant_idx = args.index("/grant:r")
    grant_spec = args[grant_idx + 1]
    assert grant_spec.endswith(":F")
    user_spec = grant_spec[: -len(":F")]
    assert os.environ.get("USERNAME", "") in user_spec
    assert not list(tmp_path.glob("*.pqktmp"))


def test_acl_windows_failure_mock(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """icacls non-zero exit => fail closed with typed error, temp cleaned."""
    monkeypatch.setattr(ksm, "_PLATFORM", "nt")
    if sys.platform != "win32":
        monkeypatch.setenv("USERNAME", "alice")  # reach icacls, not the missing-user error

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args, 1, b"", b"failed")

    monkeypatch.setattr(subprocess, "run", fake_run)
    target = tmp_path / "k.enc.key.json"
    with pytest.raises(KeyValidationError, match="icacls rejected"):
        enc_kp.save(target)
    assert not target.exists()
    assert not list(tmp_path.glob("*.pqktmp"))


def test_acl_posix_branch_mock(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POSIX branch applies chmod 0o600 (real effect: test_real_posix_mode_user_only)."""
    monkeypatch.setattr(ksm, "_PLATFORM", "posix")
    chmod_calls: list[tuple[Any, int]] = []
    real_chmod = os.chmod

    def recording_chmod(path: Any, mode: int) -> None:
        chmod_calls.append((path, mode))
        real_chmod(path, mode)

    # pqenv.keys.os IS the global os module; patching chmod here (restored by
    # monkeypatch) intercepts the POSIX-branch call.
    monkeypatch.setattr(os, "chmod", recording_chmod)
    target = tmp_path / "k.enc.key.json"
    enc_kp.save(target)
    assert target.exists()
    assert len(chmod_calls) == 1
    assert chmod_calls[0][1] == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes only")
def test_real_posix_mode_user_only(enc_kp: EncryptionKeyPair, tmp_path: Path) -> None:
    """Unmocked: saved keys and vaults are 0o600 even with a permissive umask and a
    group/world-readable file already at the target path."""
    key_file = tmp_path / "k.enc.key.json"
    vault_file = tmp_path / "v.pqk"
    for f in (key_file, vault_file):
        f.write_bytes(b"old")
        f.chmod(0o666)
    old_umask = os.umask(0)
    try:
        enc_kp.save(key_file)
        save_vault(enc_kp, vault_file, STRONG_PW)
    finally:
        os.umask(old_umask)
    for f in (key_file, vault_file):
        assert stat.S_IMODE(f.stat().st_mode) == 0o600, f.name


@pytest.mark.skipif(os.name != "nt" or shutil.which("icacls") is None, reason="Windows icacls only")
def test_real_windows_acl_user_only(
    enc_kp: EncryptionKeyPair, tmp_path: Path
) -> None:
    """Real (unmocked) behavioral proof on this host: after save, the file DACL
    has inheritance disabled and exactly one allow-ACE — the current user."""

    def user_sid() -> str:
        proc = subprocess.run(["whoami", "/user", "/fo", "csv"], capture_output=True, timeout=60)
        assert proc.returncode == 0
        rows = list(csv.reader(io.StringIO(proc.stdout.decode("mbcs", errors="replace"))))
        return rows[1][1]

    def sddl_of(path: Path) -> str:
        sddl_file = path.with_suffix(".sddl.txt")
        proc = subprocess.run(["icacls", str(path), "/save", str(sddl_file)],
                              capture_output=True, timeout=60)
        assert proc.returncode == 0, proc.stderr
        text = sddl_file.read_bytes().decode("utf-16", errors="replace")
        sddl_file.unlink()
        return text

    sid = user_sid()
    # SDDL abbreviates the built-in Administrator account (RID 500, used by CI runners).
    trustee = "LA" if sid.endswith("-500") else sid
    key_file = tmp_path / "k.enc.key.json"
    enc_kp.save(key_file)
    vault_file = tmp_path / "v.pqk"
    save_vault(enc_kp, vault_file, STRONG_PW)

    for f in (key_file, vault_file):
        sddl = sddl_of(f)
        assert "D:P" in sddl, f"inheritance not disabled for {f.name}: {sddl!r}"
        assert sddl.count("(A;") == 1, f"expected exactly one allow-ACE for {f.name}: {sddl!r}"
        assert f";;;{trustee})" in sddl, f"current user SID missing for {f.name}: {sddl!r}"


def test_plaintext_save_atomic_overwrite_and_roundtrip(
    enc_kp: EncryptionKeyPair, sign_kp: SigningKeyPair, tmp_path: Path
) -> None:
    """Save() leaves no temp files, overwrites atomically, and
    round-trips through load()."""
    priv = tmp_path / "a.enc.key.json"
    pub = tmp_path / "a.enc.pub.json"
    enc_kp.save(priv)
    enc_kp.public.save(pub)
    assert not list(tmp_path.glob("*.pqktmp"))
    # atomic overwrite of an existing target
    enc_kp.save(priv)
    assert not list(tmp_path.glob("*.pqktmp"))
    assert EncryptionKeyPair.load(priv).key_id_hex == enc_kp.key_id_hex
    assert json.loads(pub.read_text(encoding="utf-8"))["key_id"] == enc_kp.key_id_hex

    spriv = tmp_path / "a.sign.key.json"
    sign_kp.save(spriv)
    assert SigningKeyPair.load(spriv).key_id_hex == sign_kp.key_id_hex
    assert priv.read_text(encoding="utf-8") == enc_kp.to_json()


# ---------------------------------------------------------------------------
# 7. Canonical passphrase policy (str/bytes), ACL applied before write
# ---------------------------------------------------------------------------

def _seal_verdict(kp: EncryptionKeyPair | SigningKeyPair, pw: str | bytes) -> str:
    """Seal-policy verdict only: 'accepted' or 'rejected' (KeystoreError)."""
    try:
        seal_key_to_vault(kp, pw)
    except KeystoreError:
        return "rejected"
    return "accepted"


# (label, str form, bytes form, expected verdict for BOTH APIs). The bytes form
# is always the exact UTF-8 encoding of the str form — the same logical
# passphrase must get the same verdict via both APIs.
PASSPHRASE_EQUIVALENCE_CASES: list[tuple[str, str, bytes, str]] = [
    ("multibyte single-repeat 6x é (6 cp / 12 bytes)", "éééééé", "éééééé".encode("utf-8"), "rejected"),
    ("multibyte single-repeat 12x é (12 cp / 24 bytes)", "é" * 12, ("é" * 12).encode("utf-8"), "rejected"),
    ("ascii single-repeat", "aaaaaaaaaaaa", b"aaaaaaaaaaaa", "rejected"),
    ("blocklisted", "password1234", b"password1234", "rejected"),
    ("blocklisted mixed-case padded", "  LetMeIn123  ", b"  LetMeIn123  ", "rejected"),
    ("whitespace-only 12 spaces", "            ", b"            ", "rejected"),
    ("empty", "", b"", "rejected"),
    ("11 bytes ascii (below minimum)", "x7Qq9#mZ2vL", b"x7Qq9#mZ2vL", "rejected"),
    ("12 bytes ascii (at minimum)", "x7Qq9#mZ2vL8", b"x7Qq9#mZ2vL8", "accepted"),
    ("strong ascii", STRONG_PW, STRONG_PW.encode("utf-8"), "accepted"),
    # The minimum is measured in BYTES (E0 threshold, not a NIST claim): 8 code
    # points / 14 UTF-8 bytes passes the byte minimum for BOTH APIs; the
    # code-point repeat check (3 distinct) and blocklist still apply.
    ("multibyte above byte-minimum (8 cp / 14 bytes)", "ééééééab", "ééééééab".encode("utf-8"), "accepted"),
]


@pytest.mark.parametrize("label,str_pw,bytes_pw,expected", PASSPHRASE_EQUIVALENCE_CASES)
def test_seal_policy_str_bytes_equivalence(
    enc_kp: EncryptionKeyPair, label: str, str_pw: str, bytes_pw: bytes, expected: str
) -> None:
    """ONE canonical policy — the same logical passphrase gets
    the same verdict via the str and bytes APIs (no more dual rule sets)."""
    v_str = _seal_verdict(enc_kp, str_pw)
    v_bytes = _seal_verdict(enc_kp, bytes_pw)
    assert v_str == expected, f"{label}: str API verdict {v_str!r} != {expected!r}"
    assert v_bytes == expected, f"{label}: bytes API verdict {v_bytes!r} != {expected!r}"
    assert v_str == v_bytes, f"{label}: str/bytes asymmetry ({v_str!r} vs {v_bytes!r})"


# Non-UTF-8 bytes passphrases: must fail closed with a typed KeystoreError.
# b"letmein123\xff\xfe" is the blocklist-bypass attack shape (blocklisted prefix +
# invalid UTF-8 tail used to skip the blocklist on UnicodeDecodeError).
NON_UTF8_PASSPHRASE_CASES: list[bytes] = [
    b"letmein123\xff\xfe",
    b"\xff\xfe" + b"a" * 10,
    b"valid-prefix-\xff",
    b"\xc0\xaf" + b"b" * 10,        # overlong UTF-8 encoding (invalid)
    b"\xed\xa0\x80" + b"c" * 9,     # UTF-8-encoded surrogate (invalid)
    b"abc" + b"\x80" * 9,           # lone continuation bytes
]


@pytest.mark.parametrize("pw", NON_UTF8_PASSPHRASE_CASES)
def test_non_utf8_bytes_passphrase_fails_closed(enc_kp: EncryptionKeyPair, pw: bytes) -> None:
    """Strict UTF-8 decode or fail closed — non-UTF-8 bytes
    passphrases are rejected with a typed KeystoreError; the blocklist is never
    silently skipped on UnicodeDecodeError."""
    with pytest.raises(KeystoreError) as excinfo:
        seal_key_to_vault(enc_kp, pw)
    assert not isinstance(excinfo.value, UnicodeDecodeError)


def _seal_v2_with_raw_passphrase(
    kp: EncryptionKeyPair | SigningKeyPair, pw_raw: bytes
) -> dict[str, Any]:
    """Hand-roll a pqenv-vault-v2 vault under ARBITRARY raw passphrase bytes,
    exactly as the older sealer allowed (no UTF-8 validity requirement).
    Used only to pin load-side compatibility for legacy vaults."""
    role = "encrypt" if isinstance(kp, EncryptionKeyPair) else "sign"
    suite_id = int(kp.suite.suite_id)
    spec = SUITE_BY_ID[suite_id]
    salt = os.urandom(16)
    nonce = os.urandom(12)
    pw_buf = bytearray(pw_raw)
    kek = ks._derive_kek(pw_buf, salt)
    wipe_bytes(pw_buf)
    aad = (
        f"pqenv-vault-v2|suite={suite_id}|suite_name={spec.name}|role={role}"
        f"|key_id={kp.key_id_hex}|pk_pq={_b64e(kp.public.pk_pq)}|pk_cl={_b64e(kp.public.pk_cl)}"
    ).encode("utf-8")
    pt = json.dumps(kp.to_dict(), sort_keys=True).encode("utf-8")
    ct = AESGCM(bytes(kek)).encrypt(nonce, pt, aad)
    return {
        "format": "pqenv-vault-v2",
        "kdf": {"name": "argon2id", "memory_cost": 65536, "lanes": 4, "iterations": 3, "salt": _b64e(salt)},
        "cipher": {"name": "AES-256-GCM", "nonce": _b64e(nonce)},
        "suite_id": suite_id,
        "suite_name": spec.name,
        "role": role,
        "key_id": kp.key_id_hex,
        "pk_pq": _b64e(kp.public.pk_pq),
        "pk_cl": _b64e(kp.public.pk_cl),
        "ciphertext": _b64e(ct),
    }


def test_load_legacy_non_utf8_bytes_vault_remains_openable(enc_kp: EncryptionKeyPair) -> None:
    """Documented load-side asymmetry:
    loads enforce only the max byte bound, so a legacy vault sealed under a
    non-UTF-8 bytes passphrase (possible under the older seal policy)
    remains openable — while NEW seals refuse that passphrase (fail closed)."""
    pw = b"letmein123\xff\xfe"
    vault = _seal_v2_with_raw_passphrase(enc_kp, pw)
    loaded = load_key_from_vault(vault, pw)
    assert loaded.key_id_hex == enc_kp.key_id_hex
    with pytest.raises(KeystoreError):
        seal_key_to_vault(enc_kp, pw)


def test_acl_applied_before_any_payload_bytes_keys_save(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spy: at the moment the restrictive ACL is applied to the
    O_EXCL temp file, ZERO payload bytes exist on disk. (Before the fix the full
    plaintext key was already written under the inherited broad DACL.)"""
    seen: dict[str, Any] = {}
    real_acl = ksm._apply_restrictive_acl

    def spy(path: Path) -> None:
        seen["name"] = path.name
        seen["size_at_acl_time"] = os.stat(path).st_size
        with open(path, "rb") as f:  # concurrent read of the still-open temp file
            seen["content_at_acl_time"] = f.read()
        real_acl(path)

    monkeypatch.setattr(ksm, "_apply_restrictive_acl", spy)
    target = tmp_path / "k.enc.key.json"
    enc_kp.save(target)
    assert seen["name"].endswith(".pqktmp")
    assert seen["size_at_acl_time"] == 0, (
        f"payload bytes on disk at ACL-application time: {seen['size_at_acl_time']}"
    )
    assert seen["content_at_acl_time"] == b""
    assert EncryptionKeyPair.load(target).key_id_hex == enc_kp.key_id_hex
    assert not list(tmp_path.glob("*.pqktmp"))


def test_acl_applied_before_any_payload_bytes_save_vault(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spy, keystore.save_vault (encrypted vault payload):
    zero payload bytes on disk at ACL-application time."""
    seen: dict[str, Any] = {}
    # Same function object save_vault calls (keystore imported it from keys);
    # sourced from pqenv.keys where it is defined (explicit export for mypy).
    real_acl = ksm._apply_restrictive_acl

    def spy(path: Path) -> None:
        seen["size_at_acl_time"] = os.stat(path).st_size
        with open(path, "rb") as f:
            seen["content_at_acl_time"] = f.read()
        real_acl(path)

    monkeypatch.setattr(ks, "_apply_restrictive_acl", spy)
    target = tmp_path / "v.pqk"
    save_vault(enc_kp, target, STRONG_PW)
    assert seen["size_at_acl_time"] == 0, (
        f"payload bytes on disk at ACL-application time: {seen['size_at_acl_time']}"
    )
    assert seen["content_at_acl_time"] == b""
    assert load_vault(target, STRONG_PW).key_id_hex == enc_kp.key_id_hex
    assert not list(tmp_path.glob("*.pqktmp"))


def test_acl_precedes_first_payload_write_keys_save(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ordering proof: the restrictive ACL is applied strictly
    BEFORE the first os.write of payload bytes (event-timeline assertion)."""
    timeline: list[str] = []
    canary = enc_kp.key_id_hex.encode("ascii")
    real_write = os.write

    def acl_stub(path: Path) -> None:
        timeline.append("acl")

    def write_spy(fd: int, data: Any) -> int:
        if canary in bytes(data):
            timeline.append("payload-write")
        return real_write(fd, data)

    shim = types.SimpleNamespace(
        getpid=os.getpid, open=os.open, write=write_spy, close=os.close, replace=os.replace,
    )
    monkeypatch.setattr(ksm, "os", shim)
    monkeypatch.setattr(ksm, "_apply_restrictive_acl", acl_stub)
    target = tmp_path / "k.enc.key.json"
    enc_kp.save(target)
    assert "payload-write" in timeline, "payload canary never written (test bug)"
    assert timeline.index("acl") < timeline.index("payload-write"), (
        f"payload written before ACL application: {timeline}"
    )
    assert EncryptionKeyPair.load(target).key_id_hex == enc_kp.key_id_hex


def test_acl_precedes_first_payload_write_save_vault(
    enc_kp: EncryptionKeyPair, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ordering proof for keystore.save_vault."""
    timeline: list[str] = []
    canary = enc_kp.key_id_hex.encode("ascii")
    real_write = os.write

    def acl_stub(path: Path) -> None:
        timeline.append("acl")

    def write_spy(fd: int, data: Any) -> int:
        if canary in bytes(data):
            timeline.append("payload-write")
        return real_write(fd, data)

    shim = types.SimpleNamespace(
        urandom=os.urandom, getpid=os.getpid, open=os.open,
        write=write_spy, close=os.close, replace=os.replace,
    )
    monkeypatch.setattr(ks, "os", shim)
    monkeypatch.setattr(ks, "_apply_restrictive_acl", acl_stub)
    target = tmp_path / "v.pqk"
    save_vault(enc_kp, target, STRONG_PW)
    assert "payload-write" in timeline, "payload canary never written (test bug)"
    assert timeline.index("acl") < timeline.index("payload-write"), (
        f"payload written before ACL application: {timeline}"
    )
    assert load_vault(target, STRONG_PW).key_id_hex == enc_kp.key_id_hex
