"""Seed-only key generation, strict domain-pinned serialization, and deterministic key IDs.

Design rules enforced here:
1. ML-KEM private keys are ALWAYS stored and loaded as 64-byte FIPS 203 seeds (`from_seed_bytes`),
   eliminating malformed expanded decapsulation key attacks (Schmieg, ePrint 2024/523).
2. ML-DSA private keys are ALWAYS stored and loaded as 32-byte FIPS 204 seeds.
3. Every key is strictly pinned to one `suite_id` and one `role` ("encrypt" or "sign");
   cross-suite or cross-role reuse is structurally rejected.
4. Key IDs are deterministic 32-byte domain-separated SHA3-256 digests over
   `(suite_id, role, canonical_public_bytes)`.

Secret-file and parsing hardening:
- `save()` methods now write via `_atomic_write_secret`: exclusive temp creation
  (O_EXCL), owner-only mode 0o600, explicit restrictive ACL
  (`_apply_restrictive_acl`) applied immediately after temp creation and BEFORE
  any payload bytes are written, atomic `os.replace`, temp
  cleanup on failure. Overwrite semantics are preserved. POSIX mode-bit
  effectiveness is UNVERIFIED (tested on Windows only); Windows ACL handling uses
  `icacls` (no shell, no network) and fails closed if the restrictive ACL cannot
  be applied.
- Strict canonical base64url decoding (alphabet-validated + re-encode check).
- Typed `KeyValidationError` for malformed key JSON (missing fields, bad types,
  invalid hex/JSON/UTF-8) instead of raw `KeyError`/`ValueError`/`AttributeError`;
  client-facing load errors never contain absolute filesystem paths.

Shared writer and key-object hardening:
- ONE shared secret-file writer (`_SecretFileWriter`) is used by
  `save()` here, by `keystore.save_vault`, and by both PQEV2 stream writers.
- Cleanup runs on `BaseException` (Ctrl-C / `SystemExit`), so no
  `.pqktmp`/`.pqtmp` survives an in-process interrupt. A hard process kill or
  power loss can still leave one (`find_stale_secret_temp_files` reports them;
  they are never deleted automatically).
- Failure cleanup zero-fills through the still-open descriptor (never
  re-opens by path, never follows a link) and only unlinks a temp this call
  created.
- `fsync` before the atomic replace (directory fsync is not done).
- On a Windows host the ACL principal comes from the process token
  (`GetTokenInformation(TokenUser)` + `LookupAccountSidW` via `ctypes`), not
  from the spoofable `USERNAME`/`USERDOMAIN` environment variables.
- Keys only accept registry suites; keypairs must match
  their embedded public key's suite and type; secret fields are excluded from
  `repr()`.
- Key files are size-capped, duplicate JSON keys are rejected, and
  `RecursionError`/`ValueError` from the JSON parser map to `KeyValidationError`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, mlkem, x448, x25519

from .errors import KeyValidationError
from .suites import SuiteId, SuiteSpec, get_suite, registry_suite

KEY_FORMAT_VERSION = "pqenv-key-v1"
KEY_ID_DOMAIN = b"pqenv-v1-keyid"

# Platform captured at import so tests can monkeypatch the branch under test.
_PLATFORM = os.name
_SECRET_FILE_MODE = 0o600
_SECRET_OPEN_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
_SECRET_TEMP_SUFFIX = ".pqktmp"
STREAM_TEMP_SUFFIX = ".pqtmp"
SECRET_TEMP_SUFFIXES: tuple[str, ...] = (_SECRET_TEMP_SUFFIX, STREAM_TEMP_SUFFIX)
MAX_KEY_FILE_BYTES = 1024 * 1024  # 1 MiB: real key files are a few KiB
_WIPE_CHUNK = 65536
# The real `os` module, bound under a second name. Failure cleanup uses it so a
# caller-module `os` shim (tests) cannot turn cleanup itself into a failure.
_os_real: ModuleType = os


def wipe_bytes(buf: bytearray) -> None:
    """Overwrite a `bytearray` in place with zeros.

    Honesty note: this only clears the one mutable
    buffer it is given. CPython keeps immutable `bytes`/`str` copies of secrets
    (function arguments, return values, OpenSSL-side copies, JSON text, the
    `cryptography` key objects) that cannot be wiped from Python. This is NOT a
    memory-zeroization guarantee for any secret in pqenv.
    """
    if not isinstance(buf, bytearray):
        raise TypeError("wipe_bytes requires a mutable bytearray")
    if buf:
        buf[:] = b"\x00" * len(buf)


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _b64d(text: str, field: str) -> bytes:
    """Strict canonical base64url decode: alphabet-validated and re-encode-checked."""
    if not isinstance(text, str):
        raise KeyValidationError(f"Key field {field!r} must be a base64url string")
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise KeyValidationError(f"Invalid base64url in key field {field!r}") from exc
    try:
        decoded = base64.b64decode(raw, altchars=b"-_", validate=True)
    except Exception as exc:
        raise KeyValidationError(f"Invalid base64url in key field {field!r}") from exc
    if _b64e(decoded) != text:
        raise KeyValidationError(f"Non-canonical base64url in key field {field!r}")
    return decoded


def _require_field(data: dict[str, Any], field: str) -> Any:
    """Return a required key-file field or raise a typed error (no raw KeyError)."""
    value = data.get(field)
    if value is None:
        raise KeyValidationError(f"Key file missing required field {field!r}")
    return value


def _parse_suite_id(data: dict[str, Any]) -> SuiteSpec:
    """Strict integer-only suite_id parsing (bool/float/str rejected) with typed errors."""
    suite_raw = _require_field(data, "suite_id")
    if isinstance(suite_raw, bool) or not isinstance(suite_raw, int):
        raise KeyValidationError("Key field 'suite_id' must be an integer")
    try:
        return get_suite(suite_raw)
    except ValueError as exc:
        raise KeyValidationError(f"Unknown suite_id in key file: {suite_raw!r}") from exc


def _parse_key_id(data: dict[str, Any]) -> bytes:
    """Canonical 64-char lowercase hex key_id parsing with typed errors."""
    key_id_raw = _require_field(data, "key_id")
    if not isinstance(key_id_raw, str) or len(key_id_raw) != 64:
        raise KeyValidationError("Key field 'key_id' must be a 64-char hex string")
    try:
        key_id = bytes.fromhex(key_id_raw)
    except ValueError as exc:
        raise KeyValidationError("Key field 'key_id' is not valid hex") from exc
    if key_id.hex() != key_id_raw:
        raise KeyValidationError("Key field 'key_id' must be canonical lowercase hex")
    return key_id


class DuplicateJsonKeyError(ValueError):
    """A JSON object contained the same key more than once."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise DuplicateJsonKeyError("duplicate JSON object key")
        out[key] = value
    return out


def read_bounded_json_file(path: str | Path, max_bytes: int, error_cls: type[Exception], what: str) -> Any:
    """Read and parse a small JSON file with typed, path-free errors.

    - The file is read in binary with a hard cap of `max_bytes` (no unbounded read).
    - Duplicate object keys are rejected (no silent last-wins).
    - `RecursionError` (deep nesting) and `ValueError` (e.g. >4300-digit
      integers) are mapped to `error_cls`, like malformed JSON.
    Error messages never contain the path.
    """
    p = Path(path)
    try:
        with p.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        raise error_cls(f"Unable to read {what} ({type(exc).__name__})") from exc
    if len(raw) > max_bytes:
        raise error_cls(f"{what[0].upper()}{what[1:]} exceeds the maximum size ({max_bytes} bytes)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise error_cls(f"{what[0].upper()}{what[1:]} is not valid UTF-8") from exc
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except DuplicateJsonKeyError as exc:
        raise error_cls(f"{what[0].upper()}{what[1:]} contains duplicate JSON keys") from exc
    except (ValueError, RecursionError) as exc:  # JSONDecodeError is a ValueError
        raise error_cls(f"{what[0].upper()}{what[1:]} is not valid JSON") from exc


def _load_key_json(path: str | Path) -> Any:
    """Read and parse a key file with typed, path-free client-facing errors."""
    return read_bounded_json_file(path, MAX_KEY_FILE_BYTES, KeyValidationError, "key file")


def _windows_token_account() -> str | None:
    """`DOMAIN\\name` of the user in this process's access token, or None.

    Derived from the token via `ctypes` (no subprocess, no environment
    variables), so a spoofed `USERNAME=*S-1-1-0` cannot redirect the grant.
    Returns None when not running on Windows or when the lookup fails.
    """
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except OSError:
        return None
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.LookupAccountSidW.restype = wintypes.BOOL
    advapi32.LookupAccountSidW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.c_int),
    ]
    token_query = 0x0008
    token_user_class = 1  # TOKEN_INFORMATION_CLASS.TokenUser
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), token_query, ctypes.byref(token)):
        return None
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, token_user_class, None, 0, ctypes.byref(needed))
        if needed.value == 0 or needed.value > 4096:
            return None
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, token_user_class, buf, needed, ctypes.byref(needed)):
            return None
        # TOKEN_USER { SID_AND_ATTRIBUTES User { PSID Sid; DWORD Attributes; } }
        psid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents.value
        if not psid:
            return None
        name = ctypes.create_unicode_buffer(256)
        domain = ctypes.create_unicode_buffer(256)
        name_len = wintypes.DWORD(256)
        domain_len = wintypes.DWORD(256)
        sid_use = ctypes.c_int(0)
        if not advapi32.LookupAccountSidW(
            None,
            psid,
            name,
            ctypes.byref(name_len),
            domain,
            ctypes.byref(domain_len),
            ctypes.byref(sid_use),
        ):
            return None
        if not name.value:
            return None
        return f"{domain.value}\\{name.value}" if domain.value else name.value
    finally:
        kernel32.CloseHandle(token)


def _env_user_spec() -> str:
    """Environment-derived principal; used ONLY when no Windows token is available.

    That happens only off-Windows when `_PLATFORM` is forced to "nt" (tests).
    SID-literal (`*S-...`) and other icacls-syntax principals are refused.
    """
    domain = os.environ.get("USERDOMAIN", "")
    user = os.environ.get("USERNAME", "")
    if not user:
        raise KeyValidationError("Cannot determine the current user for ACL hardening")
    spec = f"{domain}\\{user}" if domain else user
    if spec.startswith("*") or any(ch in spec for ch in ":()*?\"<>|\r\n\t"):
        raise KeyValidationError("Refusing a suspicious ACL principal from the environment")
    return spec


def _current_user_spec() -> str:
    """Account (`DOMAIN\\user`) for the explicit ACL grant.

    On a Windows host this is the account of the process token; the
    environment is never consulted there. A failed token lookup fails closed.
    """
    if sys.platform == "win32":
        account = _windows_token_account()
        if account is None:
            raise KeyValidationError("Cannot determine the current Windows user for ACL hardening")
        return account
    return _env_user_spec()


def _apply_restrictive_acl(path: Path) -> None:
    """Apply an explicit restrictive ACL to a freshly created secret temp file.

    Called on the EMPTY temp file immediately after O_EXCL creation, while the
    creating handle is still open and before any payload bytes are written
    — verified on Windows that icacls can set the DACL under
    those conditions; the pre-ACL window therefore exposes only an empty file.

    - POSIX: `chmod 0o600` (owner read/write only). Effectiveness of POSIX mode
      bits is UNVERIFIED (development testing ran on Windows only).
    - Windows: `icacls <path> /inheritance:r /grant:r <current-user>:F` — disables
      inheritance (removing inherited broad ACEs such as BUILTIN\\Users) and grants
      only the current user full control. Invoked without a shell and with no
      network access. Fail closed: a `KeyValidationError` is raised if the
      restrictive ACL cannot be applied, so a save never silently leaves a
      permissive DACL. Note: principals holding *explicit* (non-inherited) ACEs
      on the parent directory (e.g. SYSTEM/Administrators on some %TEMP%
      configurations) are not removed; DACL hardening does not protect against
      same-user processes, which requires OS-level controls outside this prototype.
    - Other platforms: documented no-op.
    """
    if _PLATFORM == "posix":
        try:
            os.chmod(path, _SECRET_FILE_MODE)
        except OSError as exc:
            raise KeyValidationError("Failed to set restrictive file mode 0o600") from exc
        return
    if _PLATFORM == "nt":
        user_spec = _current_user_spec()
        try:
            proc = subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user_spec}:F"],
                capture_output=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise KeyValidationError("Failed to apply restrictive Windows ACL (icacls unavailable)") from exc
        if proc.returncode != 0:
            raise KeyValidationError("Failed to apply restrictive Windows ACL (icacls rejected the operation)")
        return
    # Other platforms: no supported restrictive-ACL mechanism; documented no-op.
    return


def _fsync(fd: int) -> None:
    """Flush a file descriptor to stable storage before the atomic replace."""
    _os_real.fsync(fd)


class _SecretFileWriter:
    """Exclusive sibling temp file, published by atomic replace.

    The single implementation behind `_atomic_write_secret` (key files),
    `keystore.save_vault` (vault files) and `stream.seal_stream`/`open_stream`
    (PQEV2 ciphertext / decrypted plaintext). Lifecycle:

    1. `open()`: O_EXCL create of `.<name>.tmp.<pid>.<48-bit random><suffix>` next
       to the target, mode 0o600, then `acl(tmp_path)` (if given) on the EMPTY
       file before any payload byte is written.
    2. `write()`: full writes through the open descriptor.
    3. `commit()`: `fsync`, close, `os.replace(tmp, target)`.
    4. Leaving the `with` block without a successful `commit()` - including
       through `KeyboardInterrupt`/`SystemExit` - runs `abort()`:
       best-effort zero-fill of the bytes this writer wrote, through the still
       open descriptor (never re-opened by path, so a swapped-in link is not
       followed), then close, then unlink of the temp path - only if this
       writer created it.

    The `os_mod` used for open/write/close/replace/getpid is the caller module's
    `os` (so module-level test shims keep working); cleanup always uses the real
    `os`. Not protected: a hard kill or power loss between create and
    replace (see `find_stale_secret_temp_files`), and same-user processes.
    """

    def __init__(
        self,
        target: str | Path,
        *,
        suffix: str,
        os_mod: Any = None,
        acl: Callable[[Path], None] | None = None,
    ) -> None:
        self._os: Any = os if os_mod is None else os_mod
        self.target = Path(target)
        self.tmp_path = self.target.with_name(
            f".{self.target.name}.tmp.{self._os.getpid()}.{secrets.token_hex(6)}{suffix}"
        )
        self._acl = acl
        self._fd = -1
        self._created = False
        self._written = 0
        self._published = False

    def __enter__(self) -> _SecretFileWriter:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if not self._published:
            self.abort()

    def open(self) -> None:
        self.target.parent.mkdir(parents=True, exist_ok=True)
        self._fd = self._os.open(self.tmp_path, _SECRET_OPEN_FLAGS, _SECRET_FILE_MODE)
        self._created = True
        # The restrictive ACL is applied to the EMPTY temp while
        # the creating handle is open; that handle keeps its granted access, so
        # the writes and the final replace succeed under the restricted DACL.
        if self._acl is not None:
            self._acl(self.tmp_path)

    def write(self, data: bytes | bytearray | memoryview) -> None:
        view = memoryview(data).cast("B")
        total = len(view)
        done = 0
        while done < total:
            n = self._os.write(self._fd, view[done:])
            done += n
            self._written += n

    def commit(self) -> None:
        _fsync(self._fd)
        fd, self._fd = self._fd, -1
        self._os.close(fd)
        self._os.replace(self.tmp_path, self.target)
        self._published = True

    def abort(self) -> None:
        fd, self._fd = self._fd, -1
        try:
            if fd >= 0:
                try:
                    self._zero_fill(fd)
                except Exception:
                    pass  # best-effort only; the unlink below still runs
        finally:
            if fd >= 0:
                try:
                    _os_real.close(fd)
                except OSError:
                    pass
            if self._created and not self._published:
                self._created = False
                try:
                    _os_real.unlink(self.tmp_path)  # removes a link itself, never its target
                except OSError:
                    pass

    def _zero_fill(self, fd: int) -> None:
        remaining = self._written
        if remaining <= 0:
            return
        _os_real.lseek(fd, 0, _os_real.SEEK_SET)
        zeros = bytes(min(remaining, _WIPE_CHUNK))
        while remaining > 0:
            remaining -= _os_real.write(fd, zeros[: min(remaining, len(zeros))])


def _atomic_write_secret(
    path: str | Path,
    payload: bytes,
    *,
    os_mod: Any = None,
    acl: Callable[[Path], None] | None = None,
) -> None:
    """Atomically write secret material to `path` via `_SecretFileWriter`.

    Exclusive temp creation (O_EXCL), owner-only mode, restrictive ACL on the
    empty temp before any payload byte, fsync, atomic `os.replace`
    (overwrite semantics preserved; the target keeps the restrictive DACL), and
    cleanup on ANY exit without publish, including `KeyboardInterrupt`. `os_mod`
    and `acl` default to this module's `os` and `_apply_restrictive_acl`,
    resolved at call time.
    """
    writer = _SecretFileWriter(
        path,
        suffix=_SECRET_TEMP_SUFFIX,
        os_mod=os if os_mod is None else os_mod,
        acl=_apply_restrictive_acl if acl is None else acl,
    )
    with writer:
        writer.open()
        writer.write(payload)
        writer.commit()


def find_stale_secret_temp_files(directory: str | Path) -> list[Path]:
    """List leftover pqenv secret temp files in `directory` (report only, no deletion).

    Matches regular files (links are skipped) named `.<target>.tmp.<...>` ending
    in `.pqktmp` (key/vault) or `.pqtmp` (stream). Such files can survive a hard
    process kill or power loss. They are not deleted automatically; this
    helper never deletes anything.
    """
    found: list[Path] = []
    with os.scandir(directory) as entries:
        for entry in entries:
            name = entry.name
            if not (name.startswith(".") and ".tmp." in name and name.endswith(SECRET_TEMP_SUFFIXES)):
                continue
            if entry.is_file(follow_symlinks=False):
                found.append(Path(entry.path))
    return sorted(found, key=lambda p: p.name)


def _pin_registry_suite(obj: object) -> None:
    """Require a key's `suite` to be the registered SuiteSpec for its id.

    Replaces an equal copy by the registry instance; rejects anything else with
    `KeyValidationError` (a forged spec could otherwise disable classical
    verification for a hybrid wire suite).
    """
    suite = getattr(obj, "suite", None)
    if not isinstance(suite, SuiteSpec):
        raise KeyValidationError(f"Key suite must be a registered SuiteSpec, got {type(suite).__name__}")
    try:
        registered = registry_suite(suite)
    except ValueError as exc:
        raise KeyValidationError(str(exc)) from exc
    if registered is not suite:
        object.__setattr__(obj, "suite", registered)


def compute_key_id(suite_id: SuiteId, role: str, pk_pq: bytes, pk_cl: bytes) -> bytes:
    """Compute canonical 32-byte domain-separated key identifier."""
    h = hashlib.sha3_256()
    h.update(KEY_ID_DOMAIN)
    h.update(struct.pack(">H", int(suite_id)))
    h.update(role.encode("ascii"))
    h.update(struct.pack(">II", len(pk_pq), len(pk_cl)))
    h.update(pk_pq)
    h.update(pk_cl)
    return h.digest()


def _load_p384_private(raw_scalar: bytes) -> ec.EllipticCurvePrivateKey:
    if len(raw_scalar) != 48:
        raise KeyValidationError(f"P-384 private scalar must be 48 bytes, got {len(raw_scalar)}")
    val = int.from_bytes(raw_scalar, "big")
    if val <= 0:
        raise KeyValidationError("P-384 private scalar must be positive")
    try:
        return ec.derive_private_key(val, ec.SECP384R1())
    except Exception as exc:
        raise KeyValidationError("Invalid P-384 private scalar") from exc


def _dump_p384_private(priv: ec.EllipticCurvePrivateKey) -> bytes:
    return priv.private_numbers().private_value.to_bytes(48, "big")


def _dump_p384_public(pub: ec.EllipticCurvePublicKey) -> bytes:
    raw = pub.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    if len(raw) != 97:
        raise KeyValidationError(f"Expected 97-byte uncompressed P-384 point, got {len(raw)}")
    return raw


def _load_p384_public(raw: bytes) -> ec.EllipticCurvePublicKey:
    if len(raw) != 97 or raw[0] != 0x04:
        raise KeyValidationError("P-384 public key must be a 97-byte uncompressed SEC1 point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), raw)
    except Exception as exc:
        raise KeyValidationError("Invalid P-384 public key point") from exc


@dataclass(frozen=True, slots=True)
class EncryptionPublicKey:
    """Public key bundle for encrypting envelopes to a recipient under one fixed suite."""

    suite: SuiteSpec
    pk_pq: bytes
    pk_cl: bytes
    key_id: bytes

    def __post_init__(self) -> None:
        _pin_registry_suite(self)
        if len(self.pk_pq) != self.suite.kem_pq_pk_len:
            raise KeyValidationError(
                f"{self.suite.pq_kem} public key must be {self.suite.kem_pq_pk_len} bytes, "
                f"got {len(self.pk_pq)}"
            )
        if len(self.pk_cl) != self.suite.kem_cl_pk_len:
            raise KeyValidationError(
                f"Classical KEM public key must be {self.suite.kem_cl_pk_len} bytes, "
                f"got {len(self.pk_cl)}"
            )
        expected = compute_key_id(self.suite.suite_id, "encrypt", self.pk_pq, self.pk_cl)
        if self.key_id != expected:
            raise KeyValidationError("Encryption public key_id does not match public key bytes")
        # Validate underlying library parsing eagerly
        self.pq_object()
        if self.suite.is_hybrid:
            self.classical_object()

    @property
    def key_id_hex(self) -> str:
        return self.key_id.hex()

    def pq_object(self) -> mlkem.MLKEM768PublicKey | mlkem.MLKEM1024PublicKey:
        try:
            if self.suite.pq_kem == "ML-KEM-768":
                return mlkem.MLKEM768PublicKey.from_public_bytes(self.pk_pq)
            if self.suite.pq_kem == "ML-KEM-1024":
                return mlkem.MLKEM1024PublicKey.from_public_bytes(self.pk_pq)
        except Exception as exc:
            raise KeyValidationError(f"Invalid {self.suite.pq_kem} public key") from exc
        raise KeyValidationError(f"Unsupported PQ KEM: {self.suite.pq_kem}")

    def classical_object(
        self,
    ) -> x25519.X25519PublicKey | x448.X448PublicKey | ec.EllipticCurvePublicKey | None:
        if not self.suite.is_hybrid:
            return None
        try:
            if self.suite.classical_kem == "X25519":
                return x25519.X25519PublicKey.from_public_bytes(self.pk_cl)
            if self.suite.classical_kem == "X448":
                return x448.X448PublicKey.from_public_bytes(self.pk_cl)
            if self.suite.classical_kem == "ECDH-P384":
                return _load_p384_public(self.pk_cl)
        except KeyValidationError:
            raise
        except Exception as exc:
            raise KeyValidationError(f"Invalid {self.suite.classical_kem} public key") from exc
        raise KeyValidationError(f"Unsupported classical KEM: {self.suite.classical_kem}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": KEY_FORMAT_VERSION,
            "kind": "public",
            "role": "encrypt",
            "suite_id": int(self.suite.suite_id),
            "suite_name": self.suite.name,
            "key_id": self.key_id_hex,
            "pk_pq": _b64e(self.pk_pq),
            "pk_cl": _b64e(self.pk_cl),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    def save(self, path: str | Path) -> None:
        """Atomically write the public key JSON with restrictive ACL."""
        _atomic_write_secret(path, self.to_json().encode("utf-8"))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EncryptionPublicKey:
        if not isinstance(data, dict):
            raise KeyValidationError("Key data must be a JSON object")
        if data.get("format") != KEY_FORMAT_VERSION:
            raise KeyValidationError(f"Unsupported key format: {data.get('format')!r}")
        if data.get("kind") != "public" or data.get("role") != "encrypt":
            raise KeyValidationError("Expected a public encryption key")
        suite = _parse_suite_id(data)
        pk_pq = _b64d(_require_field(data, "pk_pq"), "pk_pq")
        pk_cl = _b64d(_require_field(data, "pk_cl"), "pk_cl")
        key_id = _parse_key_id(data)
        return cls(suite=suite, pk_pq=pk_pq, pk_cl=pk_cl, key_id=key_id)

    @classmethod
    def load(cls, path: str | Path) -> EncryptionPublicKey:
        return cls.from_dict(_load_key_json(path))


@dataclass(frozen=True, slots=True)
class EncryptionKeyPair:
    """Seed-only private encryption keypair pinned to one suite.

    `seed_pq` and `sk_cl` are excluded from `repr()`.
    """

    suite: SuiteSpec
    seed_pq: bytes = field(repr=False)
    sk_cl: bytes = field(repr=False)
    public: EncryptionPublicKey

    def __post_init__(self) -> None:
        _pin_registry_suite(self)
        if not isinstance(self.public, EncryptionPublicKey):
            raise KeyValidationError("EncryptionKeyPair.public must be an EncryptionPublicKey")
        if self.public.suite is not self.suite:
            raise KeyValidationError(
                f"Keypair suite 0x{int(self.suite.suite_id):04x} does not match its public key "
                f"suite 0x{int(self.public.suite.suite_id):04x}"
            )
        if len(self.seed_pq) != self.suite.kem_pq_seed_len:
            raise KeyValidationError(
                f"{self.suite.pq_kem} private key MUST be a {self.suite.kem_pq_seed_len}-byte "
                f"seed (expanded keys rejected per ePrint 2024/523), got {len(self.seed_pq)}"
            )
        if len(self.sk_cl) != self.suite.kem_cl_sk_len:
            raise KeyValidationError(
                f"Classical KEM private key must be {self.suite.kem_cl_sk_len} bytes, "
                f"got {len(self.sk_cl)}"
            )
        # Re-derive public bytes from seed to prove consistency
        derived_pq = self.pq_object().public_key().public_bytes_raw()
        if derived_pq != self.public.pk_pq:
            raise KeyValidationError("ML-KEM seed does not match embedded public key")
        if self.suite.is_hybrid:
            cl_obj = self.classical_object()
            assert cl_obj is not None
            if self.suite.classical_kem == "X25519":
                assert isinstance(cl_obj, x25519.X25519PrivateKey)
                derived_cl = cl_obj.public_key().public_bytes_raw()
            elif self.suite.classical_kem == "X448":
                assert isinstance(cl_obj, x448.X448PrivateKey)
                derived_cl = cl_obj.public_key().public_bytes_raw()
            else:
                assert isinstance(cl_obj, ec.EllipticCurvePrivateKey)
                derived_cl = _dump_p384_public(cl_obj.public_key())
            if derived_cl != self.public.pk_cl:
                raise KeyValidationError("Classical KEM private key does not match public key")

    @property
    def key_id(self) -> bytes:
        return self.public.key_id

    @property
    def key_id_hex(self) -> str:
        return self.public.key_id_hex

    def pq_object(self) -> mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey:
        try:
            if self.suite.pq_kem == "ML-KEM-768":
                return mlkem.MLKEM768PrivateKey.from_seed_bytes(self.seed_pq)
            if self.suite.pq_kem == "ML-KEM-1024":
                return mlkem.MLKEM1024PrivateKey.from_seed_bytes(self.seed_pq)
        except Exception as exc:
            raise KeyValidationError(f"Invalid {self.suite.pq_kem} seed") from exc
        raise KeyValidationError(f"Unsupported PQ KEM: {self.suite.pq_kem}")

    def classical_object(
        self,
    ) -> x25519.X25519PrivateKey | x448.X448PrivateKey | ec.EllipticCurvePrivateKey | None:
        if not self.suite.is_hybrid:
            return None
        if self.suite.classical_kem == "X25519":
            return x25519.X25519PrivateKey.from_private_bytes(self.sk_cl)
        if self.suite.classical_kem == "X448":
            return x448.X448PrivateKey.from_private_bytes(self.sk_cl)
        if self.suite.classical_kem == "ECDH-P384":
            return _load_p384_private(self.sk_cl)
        raise KeyValidationError(f"Unsupported classical KEM: {self.suite.classical_kem}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": KEY_FORMAT_VERSION,
            "kind": "private",
            "role": "encrypt",
            "suite_id": int(self.suite.suite_id),
            "suite_name": self.suite.name,
            "key_id": self.key_id_hex,
            "seed_pq": _b64e(self.seed_pq),
            "sk_cl": _b64e(self.sk_cl),
            "pk_pq": _b64e(self.public.pk_pq),
            "pk_cl": _b64e(self.public.pk_cl),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    def save(self, path: str | Path) -> None:
        """Atomically write the private key JSON with restrictive ACL."""
        _atomic_write_secret(path, self.to_json().encode("utf-8"))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EncryptionKeyPair:
        if not isinstance(data, dict):
            raise KeyValidationError("Key data must be a JSON object")
        if data.get("format") != KEY_FORMAT_VERSION:
            raise KeyValidationError(f"Unsupported key format: {data.get('format')!r}")
        if data.get("kind") != "private" or data.get("role") != "encrypt":
            raise KeyValidationError("Expected a private encryption key")
        suite = _parse_suite_id(data)
        seed_pq = _b64d(_require_field(data, "seed_pq"), "seed_pq")
        sk_cl = _b64d(_require_field(data, "sk_cl"), "sk_cl")
        pk_pq = _b64d(_require_field(data, "pk_pq"), "pk_pq")
        pk_cl = _b64d(_require_field(data, "pk_cl"), "pk_cl")
        key_id = _parse_key_id(data)
        pub = EncryptionPublicKey(suite=suite, pk_pq=pk_pq, pk_cl=pk_cl, key_id=key_id)
        return cls(suite=suite, seed_pq=seed_pq, sk_cl=sk_cl, public=pub)

    @classmethod
    def load(cls, path: str | Path) -> EncryptionKeyPair:
        return cls.from_dict(_load_key_json(path))


@dataclass(frozen=True, slots=True)
class SigningPublicKey:
    """Public key bundle for verifying envelope sender signatures under one fixed suite."""

    suite: SuiteSpec
    pk_pq: bytes
    pk_cl: bytes
    key_id: bytes

    def __post_init__(self) -> None:
        _pin_registry_suite(self)
        if len(self.pk_pq) != self.suite.sig_pq_pk_len:
            raise KeyValidationError(
                f"{self.suite.pq_sig} public key must be {self.suite.sig_pq_pk_len} bytes, "
                f"got {len(self.pk_pq)}"
            )
        if len(self.pk_cl) != self.suite.sig_cl_pk_len:
            raise KeyValidationError(
                f"Classical signing public key must be {self.suite.sig_cl_pk_len} bytes, "
                f"got {len(self.pk_cl)}"
            )
        expected = compute_key_id(self.suite.suite_id, "sign", self.pk_pq, self.pk_cl)
        if self.key_id != expected:
            raise KeyValidationError("Signing public key_id does not match public key bytes")
        self.pq_object()
        if self.suite.is_hybrid:
            self.classical_object()

    @property
    def key_id_hex(self) -> str:
        return self.key_id.hex()

    def pq_object(self) -> mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey:
        try:
            if self.suite.pq_sig == "ML-DSA-65":
                return mldsa.MLDSA65PublicKey.from_public_bytes(self.pk_pq)
            if self.suite.pq_sig == "ML-DSA-87":
                return mldsa.MLDSA87PublicKey.from_public_bytes(self.pk_pq)
        except Exception as exc:
            raise KeyValidationError(f"Invalid {self.suite.pq_sig} public key") from exc
        raise KeyValidationError(f"Unsupported PQ signature algorithm: {self.suite.pq_sig}")

    def classical_object(
        self,
    ) -> ed25519.Ed25519PublicKey | ed448.Ed448PublicKey | ec.EllipticCurvePublicKey | None:
        if not self.suite.is_hybrid:
            return None
        try:
            if self.suite.classical_sig == "Ed25519":
                return ed25519.Ed25519PublicKey.from_public_bytes(self.pk_cl)
            if self.suite.classical_sig == "Ed448":
                return ed448.Ed448PublicKey.from_public_bytes(self.pk_cl)
            if self.suite.classical_sig == "ECDSA-P384":
                return _load_p384_public(self.pk_cl)
        except KeyValidationError:
            raise
        except Exception as exc:
            raise KeyValidationError(f"Invalid {self.suite.classical_sig} public key") from exc
        raise KeyValidationError(f"Unsupported classical signature: {self.suite.classical_sig}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": KEY_FORMAT_VERSION,
            "kind": "public",
            "role": "sign",
            "suite_id": int(self.suite.suite_id),
            "suite_name": self.suite.name,
            "key_id": self.key_id_hex,
            "pk_pq": _b64e(self.pk_pq),
            "pk_cl": _b64e(self.pk_cl),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    def save(self, path: str | Path) -> None:
        """Atomically write the public key JSON with restrictive ACL."""
        _atomic_write_secret(path, self.to_json().encode("utf-8"))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SigningPublicKey:
        if not isinstance(data, dict):
            raise KeyValidationError("Key data must be a JSON object")
        if data.get("format") != KEY_FORMAT_VERSION:
            raise KeyValidationError(f"Unsupported key format: {data.get('format')!r}")
        if data.get("kind") != "public" or data.get("role") != "sign":
            raise KeyValidationError("Expected a public signing key")
        suite = _parse_suite_id(data)
        pk_pq = _b64d(_require_field(data, "pk_pq"), "pk_pq")
        pk_cl = _b64d(_require_field(data, "pk_cl"), "pk_cl")
        key_id = _parse_key_id(data)
        return cls(suite=suite, pk_pq=pk_pq, pk_cl=pk_cl, key_id=key_id)

    @classmethod
    def load(cls, path: str | Path) -> SigningPublicKey:
        return cls.from_dict(_load_key_json(path))


@dataclass(frozen=True, slots=True)
class SigningKeyPair:
    """Seed-only private signing keypair pinned to one suite.

    `seed_pq` and `sk_cl` are excluded from `repr()`.
    """

    suite: SuiteSpec
    seed_pq: bytes = field(repr=False)
    sk_cl: bytes = field(repr=False)
    public: SigningPublicKey

    def __post_init__(self) -> None:
        _pin_registry_suite(self)
        if not isinstance(self.public, SigningPublicKey):
            raise KeyValidationError("SigningKeyPair.public must be a SigningPublicKey")
        if self.public.suite is not self.suite:
            raise KeyValidationError(
                f"Keypair suite 0x{int(self.suite.suite_id):04x} does not match its public key "
                f"suite 0x{int(self.public.suite.suite_id):04x}"
            )
        if len(self.seed_pq) != self.suite.sig_pq_seed_len:
            raise KeyValidationError(
                f"{self.suite.pq_sig} private key MUST be a {self.suite.sig_pq_seed_len}-byte "
                f"seed, got {len(self.seed_pq)}"
            )
        if len(self.sk_cl) != self.suite.sig_cl_sk_len:
            raise KeyValidationError(
                f"Classical signing private key must be {self.suite.sig_cl_sk_len} bytes, "
                f"got {len(self.sk_cl)}"
            )
        derived_pq = self.pq_object().public_key().public_bytes_raw()
        if derived_pq != self.public.pk_pq:
            raise KeyValidationError("ML-DSA seed does not match embedded public key")
        if self.suite.is_hybrid:
            cl_obj = self.classical_object()
            assert cl_obj is not None
            if self.suite.classical_sig == "Ed25519":
                assert isinstance(cl_obj, ed25519.Ed25519PrivateKey)
                derived_cl = cl_obj.public_key().public_bytes_raw()
            elif self.suite.classical_sig == "Ed448":
                assert isinstance(cl_obj, ed448.Ed448PrivateKey)
                derived_cl = cl_obj.public_key().public_bytes_raw()
            else:
                assert isinstance(cl_obj, ec.EllipticCurvePrivateKey)
                derived_cl = _dump_p384_public(cl_obj.public_key())
            if derived_cl != self.public.pk_cl:
                raise KeyValidationError("Classical signing private key does not match public key")

    @property
    def key_id(self) -> bytes:
        return self.public.key_id

    @property
    def key_id_hex(self) -> str:
        return self.public.key_id_hex

    def pq_object(self) -> mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey:
        try:
            if self.suite.pq_sig == "ML-DSA-65":
                return mldsa.MLDSA65PrivateKey.from_seed_bytes(self.seed_pq)
            if self.suite.pq_sig == "ML-DSA-87":
                return mldsa.MLDSA87PrivateKey.from_seed_bytes(self.seed_pq)
        except Exception as exc:
            raise KeyValidationError(f"Invalid {self.suite.pq_sig} seed") from exc
        raise KeyValidationError(f"Unsupported PQ signature algorithm: {self.suite.pq_sig}")

    def classical_object(
        self,
    ) -> ed25519.Ed25519PrivateKey | ed448.Ed448PrivateKey | ec.EllipticCurvePrivateKey | None:
        if not self.suite.is_hybrid:
            return None
        if self.suite.classical_sig == "Ed25519":
            return ed25519.Ed25519PrivateKey.from_private_bytes(self.sk_cl)
        if self.suite.classical_sig == "Ed448":
            return ed448.Ed448PrivateKey.from_private_bytes(self.sk_cl)
        if self.suite.classical_sig == "ECDSA-P384":
            return _load_p384_private(self.sk_cl)
        raise KeyValidationError(f"Unsupported classical signature: {self.suite.classical_sig}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": KEY_FORMAT_VERSION,
            "kind": "private",
            "role": "sign",
            "suite_id": int(self.suite.suite_id),
            "suite_name": self.suite.name,
            "key_id": self.key_id_hex,
            "seed_pq": _b64e(self.seed_pq),
            "sk_cl": _b64e(self.sk_cl),
            "pk_pq": _b64e(self.public.pk_pq),
            "pk_cl": _b64e(self.public.pk_cl),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    def save(self, path: str | Path) -> None:
        """Atomically write the private key JSON with restrictive ACL."""
        _atomic_write_secret(path, self.to_json().encode("utf-8"))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SigningKeyPair:
        if not isinstance(data, dict):
            raise KeyValidationError("Key data must be a JSON object")
        if data.get("format") != KEY_FORMAT_VERSION:
            raise KeyValidationError(f"Unsupported key format: {data.get('format')!r}")
        if data.get("kind") != "private" or data.get("role") != "sign":
            raise KeyValidationError("Expected a private signing key")
        suite = _parse_suite_id(data)
        seed_pq = _b64d(_require_field(data, "seed_pq"), "seed_pq")
        sk_cl = _b64d(_require_field(data, "sk_cl"), "sk_cl")
        pk_pq = _b64d(_require_field(data, "pk_pq"), "pk_pq")
        pk_cl = _b64d(_require_field(data, "pk_cl"), "pk_cl")
        key_id = _parse_key_id(data)
        pub = SigningPublicKey(suite=suite, pk_pq=pk_pq, pk_cl=pk_cl, key_id=key_id)
        return cls(suite=suite, seed_pq=seed_pq, sk_cl=sk_cl, public=pub)

    @classmethod
    def load(cls, path: str | Path) -> SigningKeyPair:
        return cls.from_dict(_load_key_json(path))


def generate_encryption_keypair(suite: int | str | SuiteId | SuiteSpec = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519) -> EncryptionKeyPair:
    """Generate a fresh, seed-only encryption keypair for one suite."""
    spec = get_suite(suite)
    pq_priv: mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey
    if spec.pq_kem == "ML-KEM-768":
        pq_priv = mlkem.MLKEM768PrivateKey.generate()
    elif spec.pq_kem == "ML-KEM-1024":
        pq_priv = mlkem.MLKEM1024PrivateKey.generate()
    else:
        raise KeyValidationError(f"Unsupported PQ KEM: {spec.pq_kem}")
    seed_pq = pq_priv.private_bytes_raw()
    pk_pq = pq_priv.public_key().public_bytes_raw()

    if spec.classical_kem is None:
        sk_cl = b""
        pk_cl = b""
    elif spec.classical_kem == "X25519":
        cl_priv = x25519.X25519PrivateKey.generate()
        sk_cl = cl_priv.private_bytes_raw()
        pk_cl = cl_priv.public_key().public_bytes_raw()
    elif spec.classical_kem == "X448":
        cl_x448 = x448.X448PrivateKey.generate()
        sk_cl = cl_x448.private_bytes_raw()
        pk_cl = cl_x448.public_key().public_bytes_raw()
    elif spec.classical_kem == "ECDH-P384":
        cl_ec = ec.generate_private_key(ec.SECP384R1())
        sk_cl = _dump_p384_private(cl_ec)
        pk_cl = _dump_p384_public(cl_ec.public_key())
    else:
        raise KeyValidationError(f"Unsupported classical KEM: {spec.classical_kem}")

    key_id = compute_key_id(spec.suite_id, "encrypt", pk_pq, pk_cl)
    pub = EncryptionPublicKey(suite=spec, pk_pq=pk_pq, pk_cl=pk_cl, key_id=key_id)
    return EncryptionKeyPair(suite=spec, seed_pq=seed_pq, sk_cl=sk_cl, public=pub)


def generate_signing_keypair(suite: int | str | SuiteId | SuiteSpec = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519) -> SigningKeyPair:
    """Generate a fresh, seed-only signing keypair for one suite."""
    spec = get_suite(suite)
    pq_priv: mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey
    if spec.pq_sig == "ML-DSA-65":
        pq_priv = mldsa.MLDSA65PrivateKey.generate()
    elif spec.pq_sig == "ML-DSA-87":
        pq_priv = mldsa.MLDSA87PrivateKey.generate()
    else:
        raise KeyValidationError(f"Unsupported PQ sig: {spec.pq_sig}")
    seed_pq = pq_priv.private_bytes_raw()
    pk_pq = pq_priv.public_key().public_bytes_raw()

    if spec.classical_sig is None:
        sk_cl = b""
        pk_cl = b""
    elif spec.classical_sig == "Ed25519":
        cl_priv = ed25519.Ed25519PrivateKey.generate()
        sk_cl = cl_priv.private_bytes_raw()
        pk_cl = cl_priv.public_key().public_bytes_raw()
    elif spec.classical_sig == "Ed448":
        cl_ed448 = ed448.Ed448PrivateKey.generate()
        sk_cl = cl_ed448.private_bytes_raw()
        pk_cl = cl_ed448.public_key().public_bytes_raw()
    elif spec.classical_sig == "ECDSA-P384":
        cl_ec = ec.generate_private_key(ec.SECP384R1())
        sk_cl = _dump_p384_private(cl_ec)
        pk_cl = _dump_p384_public(cl_ec.public_key())
    else:
        raise KeyValidationError(f"Unsupported classical sig: {spec.classical_sig}")

    key_id = compute_key_id(spec.suite_id, "sign", pk_pq, pk_cl)
    pub = SigningPublicKey(suite=spec, pk_pq=pk_pq, pk_cl=pk_cl, key_id=key_id)
    return SigningKeyPair(suite=spec, seed_pq=seed_pq, sk_cl=sk_cl, public=pub)
