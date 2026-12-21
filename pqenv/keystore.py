"""Encrypted at-rest key vault (`pqenv-vault-v2`, `*.key.pqk`) using Argon2id + AES-256-GCM.

New seals use `pqenv-vault-v2` whose
AEAD AAD binds `format`, `suite_id`, the canonical `suite_name` (derived from
`suite_id` via the suite registry, never trusted from the file), `role`, `key_id`,
`pk_pq` and `pk_cl`, so outer metadata tampering, deletion, forgery, or cross-key
substitution fails authentication before deserializing seed material.

Legacy `pqenv-vault-v1` loads remain supported only with unconditional
public-key/suite consistency checks (missing or mismatched `pk_pq`/`pk_cl`/
`suite_name` is rejected) and an explicit `UserWarning` marking the vault as
legacy. V1 ciphertexts are NOT re-authenticated under the v2 AAD; callers should
re-seal (e.g. via `change_vault_passphrase`) to migrate to v2.

Additional key-at-rest hygiene enforced here:
- Bounded passphrase policy at seal time (empty/whitespace/common/repeated-char
  rejected; documented min/max), applied as ONE canonical rule set for str and
  bytes passphrases: strict UTF-8 decode with fail-closed typed
  errors (the blocklist is never skipped on UnicodeDecodeError), minimum
  measured in bytes, code-point repeat check. The exact strength threshold is
  not externally reviewed; this is NOT a NIST compliance claim.
- Strict canonical base64url decoding (validate=True + canonical re-encode check).
- Integer-only KDF parameters (bool/float/str rejected).
- Typed `KeystoreError` for Unicode/JSON failures; client-facing vault errors
  never contain absolute filesystem paths.
- `save_vault` keeps atomic temp+replace with exclusive temp creation and now
  applies an explicit restrictive ACL (see `keys._apply_restrictive_acl`)
  immediately after temp creation and BEFORE any payload bytes are written.
- `save_vault` uses the shared `keys._atomic_write_secret` writer: adds
  fsync before replace and cleanup on `KeyboardInterrupt`/`SystemExit`.
  `load_vault` caps the file at `MAX_VAULT_FILE_BYTES`, rejects
  duplicate JSON keys and maps parser `RecursionError`/`ValueError` to
  `KeystoreError`.
- Memory hygiene (best effort only): `wipe_bytes` clears only the local
  `bytearray` scratch buffers. A `str` passphrase, the `bytes(...)` copies passed
  to Argon2id/AES-GCM, OpenSSL-internal copies, the key JSON text and the key
  objects are immutable and are NOT zeroized. No zeroization guarantee is made.
"""

from __future__ import annotations

import base64
import json
import os
import warnings
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .errors import KeyValidationError, KeystoreError
from .keys import (
    EncryptionKeyPair,
    SigningKeyPair,
    _apply_restrictive_acl,
    _atomic_write_secret,
    read_bounded_json_file,
    wipe_bytes,
)
from .suites import SUITE_BY_ID

VAULT_FORMAT = "pqenv-vault-v2"
VAULT_FORMAT_V1_LEGACY = "pqenv-vault-v1"
ARGON2_MEMORY_COST = 65536
ARGON2_LANES = 4
ARGON2_ITERATIONS = 3
ARGON2_KEY_LEN = 32
SALT_LEN = 16
NONCE_LEN = 12
GCM_TAG_LEN = 16
_OPEN_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)  # kept for importers
MAX_VAULT_FILE_BYTES = 1024 * 1024  # 1 MiB: real vault files are a few KiB

# --- Passphrase policy (seal time). The exact threshold is not externally reviewed. ---
# NOT a NIST SP 800-63B compliance claim.
# ONE canonical policy for str and bytes passphrases — the minimum
# is measured in BYTES of the UTF-8 encoding for both input types (the former
# str-only MIN_PASSPHRASE_CHARS constant is removed; str and bytes can no longer
# diverge because the policy operates on the single canonical byte form).
MIN_PASSPHRASE_BYTES = 12  # minimum UTF-8 byte length, str and bytes alike
MAX_PASSPHRASE_BYTES = 1024  # bound on UTF-8 byte length (KDF input DoS bound)

# Small built-in blocklist of well-known weak passphrases (normalized: stripped,
# lowercased). Heuristic defense-in-depth only; NOT an exhaustive strength estimator.
_COMMON_PASSPHRASES = frozenset(
    {
        "password",
        "password1",
        "password12",
        "password123",
        "password1234",
        "passw0rd",
        "p@ssw0rd",
        "p@ssw0rd123",
        "letmein",
        "letmein123",
        "qwerty",
        "qwerty123",
        "qwertyuiop",
        "12345678",
        "123456789",
        "1234567890",
        "123456789012",
        "iloveyou",
        "admin",
        "admin123",
        "welcome",
        "welcome123",
        "changeme",
        "secret",
        "secret123",
        "abc123",
    }
)

# Literal field names listed in the v2 decryption-failure message (public protocol
# information: which outer metadata fields the AAD authenticates).
_V2_AAD_FIELDS = "format, suite_id, suite_name, role, key_id, pk_pq, pk_cl"
_V1_AAD_FIELDS = "format, suite_id, role, key_id (legacy v1 AAD; pk metadata verified post-decrypt)"


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _b64d(value: Any, field: str) -> bytes:
    """Strict canonical base64url decode: alphabet-validated and re-encode-checked."""
    if not isinstance(value, str):
        raise KeystoreError(f"Vault field {field!r} must be a base64url string")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise KeystoreError(f"Invalid base64url in vault field {field!r}") from exc
    try:
        decoded = base64.b64decode(raw, altchars=b"-_", validate=True)
    except Exception as exc:
        raise KeystoreError(f"Invalid base64url in vault field {field!r}") from exc
    if _b64e(decoded) != value:
        raise KeystoreError(f"Non-canonical base64url in vault field {field!r}")
    return decoded


def _passphrase_buf(passphrase: str | bytes) -> bytearray:
    """Convert a passphrase to mutable bytes; lone surrogates raise typed KeystoreError."""
    if isinstance(passphrase, str):
        try:
            return bytearray(passphrase.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise KeystoreError("Passphrase contains invalid Unicode (lone surrogate)") from exc
    if isinstance(passphrase, bytes):
        return bytearray(passphrase)
    raise KeystoreError("Passphrase must be str or bytes")


def _check_seal_passphrase_policy(pw_buf: bytearray) -> None:
    """Bounded passphrase policy, enforced at seal time only (canonical byte form).

    ONE rule set for both str and bytes passphrases: `_passphrase_buf` has already
    converted str input to its UTF-8 encoding, so the policy operates on a single
    canonical byte string and the two APIs cannot diverge:
    - non-empty, at most MAX_PASSPHRASE_BYTES (KDF input DoS bound);
    - strict UTF-8 decode — undecodable bytes fail closed with a typed
      KeystoreError, so the blocklist is NEVER skipped on UnicodeDecodeError;
    - minimum length measured in BYTES (identical bound for str and bytes);
    - whitespace-only rejected; common-passphrase blocklist on the normalized
      (stripped, lowercased) decoded text;
    - single-repeated-CODE-POINT check on the decoded text, so a multibyte
      character repeated N times cannot disguise itself as distinct bytes.

    Loads deliberately do NOT enforce min/common/UTF-8 validity (legacy vaults
    sealed under the old policy must remain openable); loads enforce only the
    maximum byte bound.
    """
    if len(pw_buf) == 0:
        raise KeystoreError("Passphrase must not be empty")
    if len(pw_buf) > MAX_PASSPHRASE_BYTES:
        raise KeystoreError(f"Passphrase exceeds the maximum of {MAX_PASSPHRASE_BYTES} bytes")
    try:
        text = bytes(pw_buf).decode("utf-8")  # strict: fail closed on non-UTF-8 bytes
    except UnicodeDecodeError as exc:
        raise KeystoreError("Passphrase bytes must be valid UTF-8") from exc
    if len(pw_buf) < MIN_PASSPHRASE_BYTES:
        raise KeystoreError(f"Passphrase must be at least {MIN_PASSPHRASE_BYTES} bytes")
    if not text.strip():
        raise KeystoreError("Passphrase must not be whitespace-only")
    if text.strip().lower() in _COMMON_PASSPHRASES:
        raise KeystoreError("Passphrase is too common (blocklisted)")
    if len(set(text)) == 1:
        raise KeystoreError("Passphrase must not consist of a single repeated character")


def _check_load_passphrase_bounds(pw_buf: bytearray) -> None:
    """Load-time bound only: reject absurdly large KDF input (DoS bound)."""
    if len(pw_buf) > MAX_PASSPHRASE_BYTES:
        raise KeystoreError(f"Passphrase exceeds the maximum of {MAX_PASSPHRASE_BYTES} bytes")


def _require_int_param(value: Any, field: str) -> int:
    """Integer-only KDF parameter check (bool/float/str rejected)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise KeystoreError(f"Vault KDF parameter {field!r} must be an integer")
    return value


def _vault_aad_v2(
    fmt: str,
    suite_id: int,
    suite_name: str,
    role: str,
    key_id_hex: str,
    pk_pq_b64: str,
    pk_cl_b64: str,
) -> bytes:
    """v2 AAD: binds format, suite_id, canonical suite_name, role, key_id, pk_pq, pk_cl.

    All values are drawn from the suite registry / validated canonical encodings;
    the file-supplied `suite_name` is never used as authority.
    """
    return (
        f"{fmt}|suite={suite_id}|suite_name={suite_name}|role={role}"
        f"|key_id={key_id_hex}|pk_pq={pk_pq_b64}|pk_cl={pk_cl_b64}"
    ).encode("utf-8")


def _vault_aad_v1(fmt: str, suite_id: int, role: str, key_id_hex: str) -> bytes:
    """Legacy v1 AAD (format|suite|role|key_id only) — used solely for v1 loads."""
    return f"{fmt}|suite={suite_id}|role={role}|key_id={key_id_hex}".encode("utf-8")


def _derive_kek(pw_buf: bytearray, salt: bytes) -> bytearray:
    kdf = Argon2id(
        salt=salt,
        length=ARGON2_KEY_LEN,
        iterations=ARGON2_ITERATIONS,
        lanes=ARGON2_LANES,
        memory_cost=ARGON2_MEMORY_COST,
    )
    return bytearray(kdf.derive(bytes(pw_buf)))


def seal_key_to_vault(
    keypair: EncryptionKeyPair | SigningKeyPair,
    passphrase: str | bytes,
    *,
    salt: bytes | None = None,
) -> dict[str, Any]:
    """Encrypt an `EncryptionKeyPair` or `SigningKeyPair` into a `pqenv-vault-v2` dict."""
    if isinstance(keypair, EncryptionKeyPair):
        role = "encrypt"
    elif isinstance(keypair, SigningKeyPair):
        role = "sign"
    else:
        raise KeystoreError("seal_key_to_vault requires an EncryptionKeyPair or SigningKeyPair")

    pw_buf = _passphrase_buf(passphrase)
    kek_buf = bytearray()
    pt_buf = bytearray()
    try:
        _check_seal_passphrase_policy(pw_buf)

        if salt is None:
            salt_bytes = os.urandom(SALT_LEN)
        else:
            if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_LEN:
                raise KeystoreError(f"Vault salt must be exactly {SALT_LEN} bytes")
            salt_bytes = bytes(salt)

        nonce = os.urandom(NONCE_LEN)
        suite_id = int(keypair.suite.suite_id)
        spec = SUITE_BY_ID.get(suite_id)
        if spec is None:
            raise KeystoreError(f"Cannot seal keypair with unregistered suite_id: 0x{suite_id:04x}")
        if keypair.suite.name != spec.name:
            raise KeystoreError("Keypair suite name does not match the canonical registry name")
        suite_name = spec.name  # canonical, derived from suite_id — never caller-trusted

        pk_pq_b64 = _b64e(keypair.public.pk_pq)
        pk_cl_b64 = _b64e(keypair.public.pk_cl)
        aad = _vault_aad_v2(
            VAULT_FORMAT, suite_id, suite_name, role, keypair.key_id_hex, pk_pq_b64, pk_cl_b64
        )

        kek_buf = _derive_kek(pw_buf, salt_bytes)
        pt_buf = bytearray(json.dumps(keypair.to_dict(), sort_keys=True).encode("utf-8"))
        ct = AESGCM(bytes(kek_buf)).encrypt(nonce, bytes(pt_buf), aad)
    except KeystoreError:
        raise
    except Exception as exc:
        raise KeystoreError("Failed to seal keypair into vault") from exc
    finally:
        wipe_bytes(pw_buf)
        wipe_bytes(kek_buf)
        wipe_bytes(pt_buf)

    return {
        "format": VAULT_FORMAT,
        "kdf": {
            "name": "argon2id",
            "memory_cost": ARGON2_MEMORY_COST,
            "lanes": ARGON2_LANES,
            "iterations": ARGON2_ITERATIONS,
            "salt": _b64e(salt_bytes),
        },
        "cipher": {
            "name": "AES-256-GCM",
            "nonce": _b64e(nonce),
        },
        "suite_id": suite_id,
        "suite_name": suite_name,
        "role": role,
        "key_id": keypair.key_id_hex,
        "pk_pq": pk_pq_b64,
        "pk_cl": pk_cl_b64,
        "ciphertext": _b64e(ct),
    }


def load_key_from_vault(
    vault_data: dict[str, Any],
    passphrase: str | bytes,
) -> EncryptionKeyPair | SigningKeyPair:
    """Decrypt and validate an `EncryptionKeyPair` or `SigningKeyPair` from a vault dict.

    Supports `pqenv-vault-v2` (current) and legacy `pqenv-vault-v1` (with
    unconditional public-key/suite consistency checks and an explicit legacy
    warning). Missing or forged `pk_pq`/`pk_cl`/`suite_name` metadata is always
    rejected — never silently accepted.
    """
    if not isinstance(vault_data, dict):
        raise KeystoreError("Vault data must be a JSON object")
    fmt = vault_data.get("format")
    if fmt == VAULT_FORMAT:
        legacy = False
    elif fmt == VAULT_FORMAT_V1_LEGACY:
        legacy = True
    else:
        raise KeystoreError(f"Unsupported vault format: {fmt!r}")

    kdf_meta = vault_data.get("kdf")
    if not isinstance(kdf_meta, dict) or kdf_meta.get("name") != "argon2id":
        raise KeystoreError("Invalid or unsupported vault KDF metadata")
    memory_cost = _require_int_param(kdf_meta.get("memory_cost"), "memory_cost")
    lanes = _require_int_param(kdf_meta.get("lanes"), "lanes")
    iterations = _require_int_param(kdf_meta.get("iterations"), "iterations")
    if memory_cost != ARGON2_MEMORY_COST or lanes != ARGON2_LANES or iterations != ARGON2_ITERATIONS:
        raise KeystoreError("Unsupported Argon2id parameters in vault")
    salt = _b64d(kdf_meta.get("salt"), "kdf.salt")
    if len(salt) != SALT_LEN:
        raise KeystoreError(f"Vault salt must be {SALT_LEN} bytes, got {len(salt)}")

    cipher_meta = vault_data.get("cipher")
    if not isinstance(cipher_meta, dict) or cipher_meta.get("name") != "AES-256-GCM":
        raise KeystoreError("Invalid or unsupported vault cipher metadata")
    nonce = _b64d(cipher_meta.get("nonce"), "cipher.nonce")
    if len(nonce) != NONCE_LEN:
        raise KeystoreError(f"Vault nonce must be {NONCE_LEN} bytes, got {len(nonce)}")

    suite_id_raw = vault_data.get("suite_id")
    if isinstance(suite_id_raw, bool) or not isinstance(suite_id_raw, int):
        raise KeystoreError("Vault suite_id must be an integer")
    spec = SUITE_BY_ID.get(suite_id_raw)
    if spec is None:
        raise KeystoreError(f"Unknown suite_id in vault: 0x{suite_id_raw:04x}")

    # suite_name authority derives from suite_id; the file value must be present
    # and exactly canonical (deletion/forgery rejected for both v1 and v2).
    suite_name_raw = vault_data.get("suite_name")
    if not isinstance(suite_name_raw, str) or suite_name_raw != spec.name:
        raise KeystoreError("Vault suite_name is missing or does not match the canonical suite name")

    role = vault_data.get("role")
    if role not in ("encrypt", "sign"):
        raise KeystoreError(f"Invalid vault role: {role!r}")

    key_id_raw = vault_data.get("key_id")
    if not isinstance(key_id_raw, str) or len(key_id_raw) != 64:
        raise KeystoreError("Vault key_id must be a 64-char hex string")
    try:
        key_id_bytes = bytes.fromhex(key_id_raw)
    except ValueError as exc:
        raise KeystoreError("Vault key_id is not valid hex") from exc
    if key_id_bytes.hex() != key_id_raw:
        raise KeystoreError("Vault key_id must be canonical lowercase hex")

    # Public-key metadata is REQUIRED for both formats (deletion rejected)
    # and strictly canonical base64url.
    pk_pq_field = vault_data.get("pk_pq")
    pk_cl_field = vault_data.get("pk_cl")
    if pk_pq_field is None or pk_cl_field is None:
        raise KeystoreError("Vault is missing required public-key metadata (pk_pq/pk_cl)")
    pk_pq_bytes = _b64d(pk_pq_field, "pk_pq")
    pk_cl_bytes = _b64d(pk_cl_field, "pk_cl")

    ct = _b64d(vault_data.get("ciphertext"), "ciphertext")
    if len(ct) < GCM_TAG_LEN:
        raise KeystoreError("Vault ciphertext shorter than GCM tag")

    if legacy:
        aad = _vault_aad_v1(VAULT_FORMAT_V1_LEGACY, suite_id_raw, role, key_id_raw)
        aad_fields = _V1_AAD_FIELDS
    else:
        # AAD reconstructs from validated canonical field values; suite_name
        # authority is the registry-derived spec.name, not the file value.
        aad = _vault_aad_v2(VAULT_FORMAT, suite_id_raw, spec.name, role, key_id_raw, pk_pq_field, pk_cl_field)
        aad_fields = _V2_AAD_FIELDS

    pw_buf = _passphrase_buf(passphrase)
    kek_buf = bytearray()
    pt_buf = bytearray()
    try:
        _check_load_passphrase_bounds(pw_buf)
        kek_buf = _derive_kek(pw_buf, salt)
        try:
            pt_buf = bytearray(AESGCM(bytes(kek_buf)).decrypt(nonce, ct, aad))
        except InvalidTag as exc:
            raise KeystoreError(
                "Vault decryption failed (wrong passphrase or tampered vault; "
                f"AAD-authenticated metadata: {aad_fields})"
            ) from exc

        try:
            inner = json.loads(pt_buf.decode("utf-8"))
        except Exception as exc:
            raise KeystoreError("Decrypted vault payload is not valid UTF-8 JSON") from exc
        if not isinstance(inner, dict):
            raise KeystoreError("Decrypted vault payload must be a JSON object")

        try:
            kp: EncryptionKeyPair | SigningKeyPair = (
                EncryptionKeyPair.from_dict(inner)
                if role == "encrypt"
                else SigningKeyPair.from_dict(inner)
            )
        except (KeyValidationError, KeyError, TypeError, ValueError) as exc:
            raise KeystoreError("Decrypted vault key material failed validation") from exc

        if int(kp.suite.suite_id) != suite_id_raw:
            raise KeystoreError("Decrypted key suite_id does not match vault metadata")
        if kp.key_id_hex != key_id_raw:
            raise KeystoreError("Decrypted key_id does not match vault metadata")
        # Unconditional public-key consistency for BOTH formats: present
        # fields must match the decrypted key; for v2 this is defense-in-depth
        # behind the AAD binding, for v1 it is the only pk integrity check.
        if pk_pq_bytes != kp.public.pk_pq:
            raise KeystoreError("Vault pk_pq metadata does not match decrypted key")
        if pk_cl_bytes != kp.public.pk_cl:
            raise KeystoreError("Vault pk_cl metadata does not match decrypted key")
    finally:
        wipe_bytes(pw_buf)
        wipe_bytes(kek_buf)
        wipe_bytes(pt_buf)

    if legacy:
        warnings.warn(
            "Loaded a legacy pqenv-vault-v1 vault: public-key metadata is verified "
            "post-decrypt but NOT AAD-bound. Re-seal to pqenv-vault-v2 (e.g. via "
            "change_vault_passphrase) for full metadata authentication.",
            UserWarning,
            stacklevel=2,
        )
    return kp


def save_vault(
    keypair: EncryptionKeyPair | SigningKeyPair,
    path: str | Path,
    passphrase: str | bytes,
) -> None:
    """Seal `keypair` and atomically write the encrypted vault JSON to `path`.

    Atomic temp+replace with exclusive temp creation (O_EXCL) and an explicit
    restrictive ACL applied to the temp file immediately after creation and
    BEFORE any payload bytes are written, so secret material
    never exists on disk under the inherited (broad) DACL and the replaced
    target carries the restrictive DACL. Overwrite semantics are preserved via
    `os.replace` (after fsync); the temp file is cleaned up on any failure,
    including `KeyboardInterrupt`. A hard kill can still leave a
    `.pqktmp` holding vault ciphertext (see `keys.find_stale_secret_temp_files`).
    """
    vault = seal_key_to_vault(keypair, passphrase)
    payload = (json.dumps(vault, indent=2, sort_keys=True) + "\n").encode("utf-8")
    # The shared `keys._atomic_write_secret` writer -
    # O_EXCL temp, restrictive ACL on the EMPTY temp before any payload byte,
    # fsync, atomic replace, cleanup on BaseException.
    # This module's `os` and `_apply_restrictive_acl` are resolved at call time.
    _atomic_write_secret(path, payload, os_mod=os, acl=_vault_acl)


def _vault_acl(path: Path) -> None:
    """Restrictive ACL for a vault temp; ACL failures surface as `KeystoreError`."""
    try:
        _apply_restrictive_acl(path)
    except KeyValidationError as exc:
        raise KeystoreError("Failed to apply restrictive ACL to vault file") from exc


def load_vault(
    path: str | Path,
    passphrase: str | bytes,
) -> EncryptionKeyPair | SigningKeyPair:
    """Read and decrypt a keypair from an encrypted vault file (`*.key.pqk`).

    Client-facing errors are generic and never contain absolute filesystem paths;
    detailed path information belongs in server-side logs only. The file
    is size-capped (`MAX_VAULT_FILE_BYTES`), duplicate JSON keys are rejected,
    and parser `RecursionError`/`ValueError` map to `KeystoreError`.
    """
    data = read_bounded_json_file(path, MAX_VAULT_FILE_BYTES, KeystoreError, "vault file")
    return load_key_from_vault(data, passphrase)


def change_vault_passphrase(
    path: str | Path,
    old_passphrase: str | bytes,
    new_passphrase: str | bytes,
) -> None:
    """Re-encrypt an existing vault file under a fresh salt, nonce, and `new_passphrase`.

    Also migrates legacy `pqenv-vault-v1` files to `pqenv-vault-v2` (the load
    emits an explicit legacy warning). The new passphrase must satisfy the
    seal-time policy; the old passphrase is only bound by the load-time maximum.
    """
    kp = load_vault(path, old_passphrase)
    save_vault(kp, path, new_passphrase)
