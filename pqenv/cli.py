# SPDX-License-Identifier: Apache-2.0
"""Command-line interface for pqenv / PQ-Sentinel (synthetic lab prototype).

Security properties:

- POLICY/ROUTE: ``seal``/``open``/``stream-seal``/``stream-open`` REQUIRE an explicit
  ``--policy`` file (``policy=None`` is never passed). Internal benchmark code
  constructs an explicit ``PeerPolicy.default(policy_id="bench-local-explicit")`` —
  the documented benchmark exception, never a silent default. ``admit-provision``
  requires ``--admin-pub`` (public-key JSON) plus an initial ``--policy`` file; the
  store enforces ``epoch == 1`` and ``policy_id == route_id``. ``policy-sign``/
  ``policy-verify``/``policy-killswitch`` require ``--route-id`` and use
  ``pqenv-signed-policy-v2``; ``policy-verify`` requires ``--current-epoch`` (strict
  ``>`` semantics, fail-closed when omitted) and ``--max-clock-skew`` (REQUIRED,
  nonnegative — freshness always enforced). ``policy-apply`` applies a v2 bundle
  with STORE-PINNED trust (no caller trust anchor). ``admit-deliver`` keeps legacy
  ``--msg-id-hex`` only as deprecated ignored metadata with a stderr warning; dedup
  remains the full 64-hex ``header_hash``.
- SERVE: integrates ``create_server``'s current signature. ``--scan-root`` defaults to
  the resolved data dir (secure confined default) and can never be None/unconfined.
  ``--admin-token-file`` / ``PQSENTINEL_ADMIN_TOKEN`` supported; direct ``--admin-token``
  (and ``--token``) argv is REFUSED at parse time. Fail-closed choice: when no admin
  token is configured, admin routes are DISABLED with a clear stderr warning (the
  server answers 503) — no implicitly generated admin credential. Repeatable
  ``--tls-allowlist host:port`` (default empty = probe disabled) and explicit
  ``--allow-private-tls`` (default False, warning when set). Queue demo call shape
  (``run_adversarial_queue_demo()`` + ``QueueDemoReport.to_dict()``) preserved.
- SECRETS: direct argv secrets (``--passphrase``/``--old-passphrase``/
  ``--new-passphrase``/``--token``/``--admin-token``) are refused with a clear parser
  error recommending ``--*-file``, environment or interactive getpass. Env-var secrets
  remain supported only with a clear stderr warning and are never echoed. Preferred:
  ``--passphrase-file``/``--token-file``/``--admin-token-file``. ``keygen`` and
  ``vault-open`` plaintext private exports print an explicit unencrypted-at-rest/ACL
  warning to stderr. No secret values in logs/errors.
- VAULT/ERRORS: ``keyinfo`` recognizes ``pqenv-key-v1`` AND both ``pqenv-vault-v1``
  and ``pqenv-vault-v2``; missing ``suite_id``/malformed JSON produce clean typed
  errors — never a raw ``KeyError`` traceback or absolute-path disclosure.
  ``keyinfo`` validates vault STRUCTURE (kdf/cipher/ciphertext presence,
  no plaintext key-material fields) before displaying ``encrypted: true`` — a
  plaintext private key mislabeled as a vault is REJECTED, and output carries
  ``encrypted_verified: false`` + ``display_only: true`` (no decryption or
  authenticity claim). ``main`` converts expected ``KeyError``/``TypeError``/JSON/
  ``OSError`` input errors to concise CLI errors; unexpected bugs still propagate
  (no broad silent except).
- POLICY-VERIFY FRESHNESS (fail-closed): ``--max-clock-skew`` is
  REQUIRED and NONNEGATIVE at parse time — standalone ``policy-verify`` ALWAYS
  enforces ``issued_at`` freshness (matching the store path); omitting the flag
  or passing a negative value is a parser error (exit 2). ``--current-epoch``
  also rejects negative values at parse time (operator-footgun fix).
- TLS/POSTURE: ``tls-probe`` integrates ``allow_private=False`` default plus an explicit
  ``--allow-private`` warning flag (synthetic loopback tests only). Posture scanning
  recognizes current vault/policy formats through ``posture.scan_path``.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import math
import os
import re
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Sequence

from .admission import AdmissionStore
from .audit import AuditLedger
from .envelope import inspect_envelope, open_envelope, seal_envelope
from .errors import KeyValidationError, PQEnvError
from .keys import (
    KEY_FORMAT_VERSION,
    EncryptionKeyPair,
    EncryptionPublicKey,
    SigningKeyPair,
    SigningPublicKey,
    generate_encryption_keypair,
    generate_signing_keypair,
)
from .keystore import (
    VAULT_FORMAT,
    VAULT_FORMAT_V1_LEGACY,
    change_vault_passphrase,
    load_vault,
    save_vault,
)
from .policy import PeerPolicy
from .posture import export_cyclonedx_cbom, scan_path
from .queue_sim import run_adversarial_queue_demo
from .signed_policy import (
    emergency_kill_switch,
    load_policy_bundle,
    save_policy_bundle,
    sign_policy_bundle,
    verify_policy_bundle,
)
from .stream import DEFAULT_CHUNK_SIZE, inspect_stream, open_stream, seal_stream
from .suites import SUITE_BY_ID, SuiteSpec, get_suite
from .tls_probe import probe_tls_endpoint

ENV_PASSPHRASE = "PQENV_PASSPHRASE"
ENV_OLD_PASSPHRASE = "PQENV_OLD_PASSPHRASE"
ENV_NEW_PASSPHRASE = "PQENV_NEW_PASSPHRASE"
ENV_API_TOKEN = "PQSENTINEL_TOKEN"
ENV_ADMIN_TOKEN = "PQSENTINEL_ADMIN_TOKEN"

BENCH_POLICY_ID = "bench-local-explicit"
"""Explicit policy id for the documented internal-benchmark exception (policy is never implicit)."""


class _RefusedSecretAction(argparse.Action):
    """Parser action that REFUSES secrets supplied directly on the command line.

    argv is observable via ``Win32_Process.CommandLine``, shell history and process
    listings, so secret values are never accepted here; the error message recommends
    ``--*-file``, the environment (warning emitted) or the interactive prompt.
    """

    def __init__(self, option_strings: Sequence[str], dest: str, **kwargs: Any) -> None:
        self._hint: str = str(kwargs.pop("hint", ""))
        super().__init__(option_strings, dest, **kwargs)

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: str | Sequence[Any] | None,
        option_string: str | None = None,
    ) -> None:
        parser.error(
            f"argument {option_string}: REFUSED: secrets must not be passed directly on the "
            f"command line (observable via Win32_Process.CommandLine, shell history and logs). "
            f"{self._hint}"
        )


def _warn(message: str) -> None:
    """Emit a warning to stderr (never to stdout, never containing secret values)."""
    print(f"WARNING: {message}", file=sys.stderr)


def _read_passphrase(
    *,
    file_path: str | None,
    env_var: str,
    prompt: str,
    confirm: bool = False,
) -> str:
    """Read a passphrase from ``--*-file``, the environment (with warning), or getpass.

    Direct argv values are refused at parse time (``_RefusedSecretAction``) and never
    reach this function. Env-var values emit a clear stderr warning and are never
    echoed. File input is preferred for automation; the interactive prompt is the
    default for humans.
    """
    if file_path is not None:
        return Path(file_path).read_text(encoding="utf-8").rstrip("\r\n")
    env_val = os.environ.get(env_var)
    if env_val is not None:
        _warn(
            f"passphrase read from environment variable {env_var}: environment values are "
            "readable by same-user processes and can leak into logs, crash dumps and child "
            "processes. Prefer --passphrase-file on an ACL-restricted file or the interactive "
            "prompt. The value is never echoed."
        )
        return env_val
    pw = getpass.getpass(prompt)
    if confirm:
        pw2 = getpass.getpass("Confirm passphrase: ")
        if pw != pw2:
            raise ValueError("Passphrases do not match")
    return pw


def _read_token_secret(*, file_path: str | None, env_var: str, label: str) -> str | None:
    """Read an API/admin token from ``--*-file`` or the environment (warning); None if unset.

    Direct argv tokens are refused at parse time. Env-var values emit a clear stderr
    warning and are never echoed. Empty or weak values are rejected by ``create_server``
    (fail-closed) and surface as clean CLI errors (exit 1).

    Token files are decoded with ``utf-8-sig`` and surrounding whitespace is
    stripped — Windows PowerShell 5.1 ``Out-File -Encoding utf8`` / ``Set-Content``
    write a UTF-8 BOM that would otherwise become part of the token (every request 401).
    """
    if file_path is not None:
        return Path(file_path).read_text(encoding="utf-8-sig").strip()
    env_val = os.environ.get(env_var)
    if env_val is not None:
        _warn(
            f"{label} read from environment variable {env_var}: environment values are "
            "readable by same-user processes and can leak into logs, crash dumps and child "
            "processes. Prefer --*-file on an ACL-restricted file. The value is never echoed."
        )
        return env_val
    return None


def _load_json_object(path: str, *, what: str) -> dict[str, Any]:
    """Read a JSON object file with typed, path-free client-facing errors."""
    p = Path(path)
    try:
        raw_text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise KeyValidationError(f"Unable to read {what} ({type(exc).__name__})") from exc
    except UnicodeDecodeError as exc:
        raise KeyValidationError(f"{what} is not valid UTF-8") from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise KeyValidationError(f"{what} is not valid JSON") from exc
    if not isinstance(data, dict):
        raise KeyValidationError(f"{what} must contain a JSON object")
    return data


def _suite_from_raw(raw: dict[str, Any]) -> SuiteSpec:
    """Resolve ``suite_id`` from a key/vault JSON dict or raise a clean typed error."""
    sid = raw.get("suite_id")
    if sid is None:
        raise KeyValidationError("Missing required field 'suite_id'")
    if isinstance(sid, bool) or not isinstance(sid, (int, str)):
        raise KeyValidationError("Field 'suite_id' must be an integer or hex string")
    try:
        return get_suite(sid)
    except (TypeError, ValueError) as exc:
        raise KeyValidationError(f"Unknown or invalid suite_id: {sid!r}") from exc


def _meta_name(value: Any) -> str | None:
    """Extract a display name from dict-or-string metadata (key and vault formats)."""
    if isinstance(value, dict):
        name = value.get("name")
        return str(name) if name is not None else None
    if isinstance(value, str):
        return value
    return None


# Scanned files and TLS peers are untrusted, so any
# text they control is stripped of terminal control sequences before printing in
# human-readable mode: ANSI CSI/OSC escapes, C0/C1 controls (incl. CR, BEL,
# backspace), DEL and Unicode bidi overrides/isolates (Trojan-Source style).
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])")
_TERMINAL_UNSAFE_RE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")

MAX_CLI_TLS_TIMEOUT_SECONDS = 120.0


def _term_safe(value: object) -> str:
    """Render untrusted text for a terminal: escapes removed, controls shown as '?'."""
    text = _ANSI_ESCAPE_RE.sub("", str(value))
    return _TERMINAL_UNSAFE_RE.sub("?", text)


def _tcp_port(value: str) -> int:
    """argparse type: TCP port 1..65535 (the library also rejects bad ports)."""
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid port: {value!r}") from None
    if not 1 <= parsed <= 65535:
        raise argparse.ArgumentTypeError(f"port must be in 1..65535, got {parsed}")
    return parsed


def _probe_timeout(value: str) -> float:
    """argparse type: finite timeout > 0 and <= MAX_CLI_TLS_TIMEOUT_SECONDS."""
    try:
        parsed = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid timeout: {value!r}") from None
    if not math.isfinite(parsed) or parsed <= 0 or parsed > MAX_CLI_TLS_TIMEOUT_SECONDS:
        raise argparse.ArgumentTypeError(
            f"timeout must be a finite number of seconds in (0, {MAX_CLI_TLS_TIMEOUT_SECONDS:g}]"
        )
    return parsed


def _nonnegative_int(value: str) -> int:
    """argparse type for strict nonnegative integers.

    Rejects negative values and non-integer strings at PARSE time (exit 2) so
    operator footguns like ``--current-epoch -1`` or ``--max-clock-skew -5``
    fail closed before any command logic runs.
    """
    try:
        parsed = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer value: {value!r}") from None
    if parsed < 0:
        raise argparse.ArgumentTypeError(f"value must be a nonnegative integer, got {parsed}")
    return parsed


# Private-key material field names that must NEVER appear in a file claiming to be
# an encrypted vault (mislabel detection). A genuine vault keeps this
# material inside the AEAD ciphertext; its presence in cleartext JSON means the
# file is a PLAINTEXT private key regardless of the claimed ``format`` value.
_PLAINTEXT_KEY_MATERIAL_FIELDS = frozenset({"seed_pq", "sk_cl"})


def _validate_vault_structure(raw: dict[str, Any], fmt: str) -> None:
    """Validate that a file claiming a vault format actually has vault structure.

    Trusting the ``format`` field alone would let a plaintext private-key JSON
    mislabeled ``pqenv-vault-v2`` display as
    ``"encrypted": true`` — misleading inventory tooling into believing plaintext
    key material was encrypted at rest. This check fails closed:

    - Definitive mislabel: private-key material fields (``seed_pq``/``sk_cl``) or
      ``kind: "private"`` present in a file claiming to be a vault -> rejected.
    - Structural requirement: a vault MUST carry ``kdf`` (object with ``name``),
      ``cipher`` (object with ``name``) and a non-empty ``ciphertext`` string.
      Their absence means the file is not a vault, whatever the ``format`` says.

    This is STRUCTURAL validation only — no decryption is attempted and no
    cryptographic authenticity is claimed (keyinfo remains display-only).
    """
    if _PLAINTEXT_KEY_MATERIAL_FIELDS & raw.keys():
        raise KeyValidationError(
            "File claims vault format but contains PLAINTEXT private-key material "
            "(seed_pq/sk_cl): mislabeled plaintext key, not an encrypted vault"
        )
    if raw.get("kind") == "private":
        raise KeyValidationError(
            "File claims vault format but kind='private': mislabeled plaintext key, "
            "not an encrypted vault"
        )
    kdf = raw.get("kdf")
    if not isinstance(kdf, dict) or not isinstance(kdf.get("name"), str):
        raise KeyValidationError(
            "File claims vault format but has no valid 'kdf' object: not a vault structure"
        )
    cipher = raw.get("cipher")
    if not isinstance(cipher, dict) or not isinstance(cipher.get("name"), str):
        raise KeyValidationError(
            "File claims vault format but has no valid 'cipher' object: not a vault structure"
        )
    ciphertext = raw.get("ciphertext")
    if not isinstance(ciphertext, str) or not ciphertext:
        raise KeyValidationError(
            "File claims vault format but has no 'ciphertext' field: not a vault structure"
        )


def _load_signing_keypair(path: str | Path) -> SigningKeyPair:
    return SigningKeyPair.load(path)


def _load_encryption_keypair(path: str | Path) -> EncryptionKeyPair:
    return EncryptionKeyPair.load(path)


def _cmd_keygen(args: argparse.Namespace) -> int:
    suite = get_suite(args.suite)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    prefix = args.name
    wrote_private = False

    if args.role in ("encrypt", "both"):
        ek = generate_encryption_keypair(suite)
        ek.save(out_dir / f"{prefix}.enc.key.json")
        ek.public.save(out_dir / f"{prefix}.enc.pub.json")
        wrote_private = True
        print(f"Generated encrypt keypair [{suite.name}] key_id={ek.key_id_hex}")

    if args.role in ("sign", "both"):
        sk = generate_signing_keypair(suite)
        sk.save(out_dir / f"{prefix}.sign.key.json")
        sk.public.save(out_dir / f"{prefix}.sign.pub.json")
        wrote_private = True
        print(f"Generated sign keypair    [{suite.name}] key_id={sk.key_id_hex}")

    if wrote_private:
        # Plaintext private exports must carry an explicit at-rest warning.
        _warn(
            "keygen wrote UNENCRYPTED private key material (seed_pq/sk_cl) as plaintext JSON "
            f"under {out_dir} - readable at rest by anything your OS account can read. Apply "
            "restrictive OS ACLs (icacls on Windows) or seal the keys with 'pqenv vault-seal' "
            "immediately; prefer vaults for anything but disposable lab keys."
        )
    return 0


def _cmd_keyinfo(args: argparse.Namespace) -> int:
    raw = _load_json_object(args.input, what="key or vault file")
    fmt = raw.get("format")
    if fmt == KEY_FORMAT_VERSION:
        suite = _suite_from_raw(raw)
        payload: dict[str, Any] = {
            "format": fmt,
            "kind": raw.get("kind"),
            "role": raw.get("role"),
            "suite_id": f"0x{int(suite.suite_id):04x}",
            "suite_name": suite.name,
            "is_hybrid": suite.is_hybrid,
            "key_id": raw.get("key_id"),
            "encrypted": False,
        }
    elif fmt in (VAULT_FORMAT, VAULT_FORMAT_V1_LEGACY):
        # Recognize BOTH the current v2 vault format and legacy v1 files.
        # Validate vault STRUCTURE before displaying encrypted=true —
        # a plaintext private key mislabeled as a vault is rejected, never displayed
        # as encrypted. Display-only: no decryption or authenticity claim is made.
        # suite_id is resolved FIRST so a missing suite_id keeps its specific error.
        suite = _suite_from_raw(raw)
        _validate_vault_structure(raw, fmt)
        payload = {
            "format": fmt,
            "kind": "vault",
            "role": raw.get("role"),
            "suite_id": f"0x{int(suite.suite_id):04x}",
            "suite_name": suite.name,
            "is_hybrid": suite.is_hybrid,
            "key_id": raw.get("key_id"),
            "encrypted": True,
            "encrypted_verified": False,
            "display_only": True,
            "legacy": fmt == VAULT_FORMAT_V1_LEGACY,
            "kdf": _meta_name(raw.get("kdf")),
            "cipher": _meta_name(raw.get("cipher")),
        }
    else:
        raise KeyValidationError(f"Unsupported key or vault format: {fmt!r}")
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_seal(args: argparse.Namespace) -> int:
    sender = _load_signing_keypair(args.sender_key)
    recipient = EncryptionPublicKey.load(args.recipient_pub)
    # --policy is REQUIRED at parse time; policy=None is never passed.
    policy = PeerPolicy.load(args.policy)
    plaintext = Path(args.input).read_bytes()
    envelope = seal_envelope(
        plaintext,
        sender=sender,
        recipient=recipient,
        context=args.context,
        policy=policy,
    )
    Path(args.output).write_bytes(envelope)
    info = inspect_envelope(envelope)
    print(
        f"Sealed {len(plaintext)} B -> {info.total_bytes} B "
        f"(overhead={info.overhead_bytes} B, suite={info.suite.name}, "
        f"policy={policy.policy_id!r} epoch={policy.epoch})"
    )
    return 0


def _cmd_open(args: argparse.Namespace) -> int:
    recipient = _load_encryption_keypair(args.recipient_key)
    sender = SigningPublicKey.load(args.sender_pub)
    # --policy is REQUIRED at parse time; policy=None is never passed.
    policy = PeerPolicy.load(args.policy)
    raw = Path(args.input).read_bytes()
    plaintext, info = open_envelope(
        raw,
        recipient=recipient,
        sender=sender,
        expected_context=args.context if args.context is not None else None,
        policy=policy,
        archive_read=args.archive_read,
    )
    Path(args.output).write_bytes(plaintext)
    warn = (
        f" WARNING: {info.policy_decision.warning}"
        if (info.policy_decision and info.policy_decision.warning)
        else ""
    )
    print(
        f"Opened & verified {len(plaintext)} B "
        f"(suite={info.suite.name}, sender={info.sender_id_hex[:16]}...{warn})"
    )
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    raw = Path(args.input).read_bytes()
    info = inspect_envelope(raw)
    payload = {
        "suite_id": f"0x{int(info.suite.suite_id):04x}",
        "suite_name": info.suite.name,
        "is_hybrid": info.suite.is_hybrid,
        "pq_kem": info.suite.pq_kem,
        "classical_kem": info.suite.classical_kem,
        "pq_sig": info.suite.pq_sig,
        "classical_sig": info.suite.classical_sig,
        "aead": info.suite.aead,
        "sender_id": info.sender_id_hex,
        "recipient_id": info.recipient_id_hex,
        "context": info.context.decode("utf-8", errors="replace"),
        "plaintext_bytes": info.plaintext_len,
        "overhead_bytes": info.overhead_bytes,
        "total_bytes": info.total_bytes,
        "header_hash": info.header_hash.hex(),
        "signature_security_claim": info.suite.signature_security_claim,
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    iterations = args.iterations
    payload = b"A" * args.payload_bytes
    # Documented exception to the explicit-policy rule: internal benchmark code constructs an EXPLICIT default
    # policy (never None) because measuring raw suite overhead is its documented purpose.
    policy = PeerPolicy.default(policy_id=BENCH_POLICY_ID)
    print(f"Benchmarking pqenv (iterations={iterations}, payload={len(payload)} B)\n")
    print(f"{'Suite':<34} {'Overhead':>10} {'Seal p50':>10} {'Open p50':>10} {'Total':>10}")
    print("-" * 80)
    for spec in SUITE_BY_ID.values():
        sk = generate_signing_keypair(spec)
        ek = generate_encryption_keypair(spec)
        seal_ms: list[float] = []
        open_ms: list[float] = []
        last_env = b""
        for _ in range(iterations):
            t0 = time.perf_counter()
            last_env = seal_envelope(
                payload, sender=sk, recipient=ek.public, context="bench-v1", policy=policy
            )
            t1 = time.perf_counter()
            pt, _ = open_envelope(
                last_env,
                recipient=ek,
                sender=sk.public,
                expected_context="bench-v1",
                policy=policy,
            )
            t2 = time.perf_counter()
            assert pt == payload
            seal_ms.append((t1 - t0) * 1000.0)
            open_ms.append((t2 - t1) * 1000.0)
        info = inspect_envelope(last_env)
        s_p50 = statistics.median(seal_ms)
        o_p50 = statistics.median(open_ms)
        print(
            f"{spec.name:<34} {info.overhead_bytes:>8} B {s_p50:>8.2f} ms "
            f"{o_p50:>8.2f} ms {s_p50 + o_p50:>8.2f} ms"
        )
    return 0


def _cmd_vault_seal(args: argparse.Namespace) -> int:
    raw = _load_json_object(args.input, what="key file")
    role = raw.get("role")
    kp: EncryptionKeyPair | SigningKeyPair
    if role == "encrypt":
        kp = EncryptionKeyPair.from_dict(raw)
    elif role == "sign":
        kp = SigningKeyPair.from_dict(raw)
    else:
        raise KeyValidationError(f"Expected private key role 'encrypt' or 'sign', got {role!r}")

    pw = _read_passphrase(
        file_path=args.passphrase_file,
        env_var=ENV_PASSPHRASE,
        prompt="New vault passphrase: ",
        confirm=True,
    )
    save_vault(kp, args.output, pw)
    print(
        f"Sealed {role} key [{kp.suite.name}] key_id={kp.key_id_hex} -> {args.output} "
        f"(format {VAULT_FORMAT})"
    )
    return 0


def _cmd_vault_open(args: argparse.Namespace) -> int:
    pw = _read_passphrase(
        file_path=args.passphrase_file,
        env_var=ENV_PASSPHRASE,
        prompt="Vault passphrase: ",
    )
    kp = load_vault(args.input, pw)
    kp.save(args.output)
    role = "encrypt" if isinstance(kp, EncryptionKeyPair) else "sign"
    # Plaintext private exports must carry an explicit at-rest warning.
    _warn(
        f"vault-open wrote UNENCRYPTED private key material to {args.output} - plaintext at "
        "rest; apply restrictive OS ACLs (icacls on Windows) or re-seal with 'pqenv vault-seal'."
    )
    print(f"Opened {role} vault [{kp.suite.name}] key_id={kp.key_id_hex} -> {args.output}")
    return 0


def _cmd_vault_passwd(args: argparse.Namespace) -> int:
    old_pw = _read_passphrase(
        file_path=args.old_passphrase_file,
        env_var=ENV_OLD_PASSPHRASE,
        prompt="Current vault passphrase: ",
    )
    new_pw = _read_passphrase(
        file_path=args.new_passphrase_file,
        env_var=ENV_NEW_PASSPHRASE,
        prompt="New vault passphrase: ",
        confirm=True,
    )
    change_vault_passphrase(args.input, old_pw, new_pw)
    print(f"Rotated vault passphrase -> {args.input} (format {VAULT_FORMAT})")
    return 0


def _cmd_stream_seal(args: argparse.Namespace) -> int:
    sender = _load_signing_keypair(args.sender_key)
    recipient = EncryptionPublicKey.load(args.recipient_pub)
    # --policy is REQUIRED at parse time; policy=None is never passed.
    policy = PeerPolicy.load(args.policy)
    msg_id = bytes.fromhex(args.msg_id) if args.msg_id else None
    expires_at: int | None = args.expires_at
    if expires_at is None and args.expires_in is not None:
        expires_at = int(time.time()) + int(args.expires_in)

    info = seal_stream(
        args.input,
        args.output,
        sender=sender,
        recipient=recipient,
        context=args.context,
        msg_id=msg_id,
        expires_at=expires_at,
        chunk_size=args.chunk_size,
        policy=policy,
    )
    print(
        f"Stream-sealed {info.plaintext_len} B -> {info.total_bytes} B "
        f"(chunks={info.chunk_count}, suite={info.suite.name}, msg_id={info.msg_id_hex}, "
        f"policy={policy.policy_id!r} epoch={policy.epoch})"
    )
    return 0


def _cmd_stream_open(args: argparse.Namespace) -> int:
    recipient = _load_encryption_keypair(args.recipient_key)
    sender = SigningPublicKey.load(args.sender_pub)
    # --policy is REQUIRED at parse time; policy=None is never passed.
    policy = PeerPolicy.load(args.policy)
    info = open_stream(
        args.input,
        args.output,
        recipient=recipient,
        sender=sender,
        expected_context=args.context if args.context is not None else None,
        policy=policy,
        archive_read=args.archive_read,
        max_clock_skew=args.max_clock_skew,
    )
    warn = (
        f" WARNING: {info.policy_decision.warning}"
        if (info.policy_decision and info.policy_decision.warning)
        else ""
    )
    print(
        f"Stream-opened & verified {info.plaintext_len} B "
        f"(chunks={info.chunk_count}, suite={info.suite.name}, msg_id={info.msg_id_hex}){warn}"
    )
    return 0


def _cmd_stream_inspect(args: argparse.Namespace) -> int:
    info = inspect_stream(args.input)
    payload = {
        "suite_id": f"0x{int(info.suite.suite_id):04x}",
        "suite_name": info.suite.name,
        "is_hybrid": info.suite.is_hybrid,
        "sender_id": info.sender_id_hex,
        "recipient_id": info.recipient_id_hex,
        "msg_id": info.msg_id_hex,
        "issued_at": info.issued_at,
        "expires_at": info.expires_at,
        "chunk_size": info.chunk_size,
        "chunk_count": info.chunk_count,
        "context": info.context.decode("utf-8", errors="replace"),
        "plaintext_bytes": info.plaintext_len,
        "overhead_bytes": info.overhead_bytes,
        "total_bytes": info.total_bytes,
        "header_hash": info.header_hash.hex(),
        "body_digest": info.body_digest.hex(),
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_policy_sign(args: argparse.Namespace) -> int:
    admin_key = _load_signing_keypair(args.admin_key)
    route_id = args.route_id
    if args.policy:
        policy = PeerPolicy.load(args.policy)
    else:
        # Documented explicit opt-in: signing an INITIAL route policy (epoch 1) when no
        # policy file is supplied. Explicit, announced, never silent and never None.
        policy = PeerPolicy.default(
            policy_id=route_id,
            required_context=args.required_context or None,
        )
        _warn(
            f"no --policy file given: signing explicit PeerPolicy.default(policy_id={route_id!r}, "
            "epoch=1) as the initial route policy (pqenv-signed-policy-v2)"
        )
    bundle = sign_policy_bundle(policy, admin_key, route_id=route_id, reason=args.reason)
    save_policy_bundle(bundle, args.output)
    print(
        f"Signed policy {policy.policy_id!r} for route {route_id!r} "
        f"(epoch={policy.epoch}, format=pqenv-signed-policy-v2, "
        f"admin={admin_key.key_id_hex[:16]}...) -> {args.output}"
    )
    return 0


def _cmd_policy_verify(args: argparse.Namespace) -> int:
    admin_pub = SigningPublicKey.load(args.admin_pub)
    bundle = load_policy_bundle(args.input)
    # --current-epoch is REQUIRED at parse time: strict bundle.epoch > current_epoch
    # semantics. Fail-closed: omitted means a parser error, never a silent pass.
    # --max-clock-skew is REQUIRED and NONNEGATIVE at parse time —
    # freshness (issued_at within now ± max_clock_skew) is ALWAYS enforced on the
    # standalone verify path, matching the store path. Omitting the flag or passing
    # a negative value is a parser error (exit 2), never a silent bounds-only pass.
    policy = verify_policy_bundle(
        bundle,
        admin_pub,
        route_id=args.route_id,
        current_epoch=args.current_epoch,
        now_utc=int(time.time()),
        max_clock_skew=args.max_clock_skew,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "verified": True,
                    "format": bundle.format,
                    "route_id": bundle.route_id,
                    "admin_key_id": bundle.admin_key_id,
                    "issued_at": bundle.issued_at,
                    "reason": bundle.reason,
                    "policy": policy.to_dict(),
                },
                indent=2,
            )
        )
    else:
        print(
            f"Verified policy {policy.policy_id!r} for route {bundle.route_id!r} "
            f"(epoch={policy.epoch}, format={bundle.format}, "
            f"allowed={len(policy.allowed_suites)}, retired={len(policy.retired_suites)})"
        )
    return 0


def _cmd_policy_killswitch(args: argparse.Namespace) -> int:
    admin_key = _load_signing_keypair(args.admin_key)
    if args.bundle:
        current_policy = load_policy_bundle(args.bundle).policy
        _warn(
            "kill-switch epoch is derived from the supplied bundle snapshot; fetch the live "
            "policy immediately before use - stale snapshots are rejected by the store's "
            "strict epoch CAS (known limitation)"
        )
    else:
        current_policy = PeerPolicy.load(args.policy)

    suite = get_suite(args.suite)
    bundle = emergency_kill_switch(
        current_policy,
        suite.suite_id,
        admin_key,
        route_id=args.route_id,
        reason=args.reason,
        allow_archive_read=args.allow_archive_read,
    )
    save_policy_bundle(bundle, args.output)
    if args.allow_archive_read:
        # Archive reads of a killed suite are an explicit, warned operator opt-in.
        _warn(
            "--allow-archive-read: the killed suite REMAINS readable in archive_read mode; "
            "this is an explicit operator opt-in and must never be used for a suite "
            "retired because it is cryptographically broken"
        )
    print(
        f"Kill-switch signed for route {args.route_id!r}: retired {suite.name} "
        f"(0x{int(suite.suite_id):04x}), new epoch={bundle.policy.epoch}, "
        f"format=pqenv-signed-policy-v2 -> {args.output}"
    )
    return 0


def _cmd_policy_apply(args: argparse.Namespace) -> int:
    bundle = load_policy_bundle(args.input)
    with AdmissionStore(args.db) as store:
        # Verification uses the STORE-PINNED admin key only — no caller trust anchor
        # is accepted or passed here.
        policy = store.apply_signed_policy(args.route_id, bundle)
    print(
        f"Applied signed policy for route {args.route_id!r}: epoch={policy.epoch} "
        f"policy_id={policy.policy_id!r} (store-pinned admin trust, format={bundle.format})"
    )
    return 0


def _cmd_admit_provision(args: argparse.Namespace) -> int:
    sender_id = (
        SigningPublicKey.load(args.sender_pub).key_id_hex
        if args.sender_pub
        else args.sender_id
    )
    recipient_id = (
        EncryptionPublicKey.load(args.recipient_pub).key_id_hex
        if args.recipient_pub
        else args.recipient_id
    )
    if not sender_id or not recipient_id:
        raise ValueError("Provide --sender-pub/--sender-id and --recipient-pub/--recipient-id")

    # --admin-pub (public-key JSON) and --policy are REQUIRED at parse time; the
    # store enforces initial epoch == 1 and policy_id == route_id.
    admin_pub = SigningPublicKey.load(args.admin_pub)
    policy = PeerPolicy.load(args.policy)
    with AdmissionStore(args.db) as store:
        store.provision_route(
            route_id=args.route_id,
            sender_id_hex=sender_id,
            recipient_id_hex=recipient_id,
            expected_context=args.context,
            policy=policy,
            admin_pub=admin_pub,
        )
    print(
        f"Provisioned route {args.route_id!r} (epoch={policy.epoch}, "
        f"admin={admin_pub.key_id_hex[:16]}...) in {args.db}"
    )
    return 0


def _cmd_admit_deliver(args: argparse.Namespace) -> int:
    recipient = _load_encryption_keypair(args.recipient_key)
    sender_pub = SigningPublicKey.load(args.sender_pub)
    raw = Path(args.input).read_bytes()
    if args.msg_id_hex is not None:
        # Legacy caller msg id is deprecated, validated-but-ignored metadata only.
        _warn(
            "--msg-id-hex is DEPRECATED and IGNORED: admission dedup identity is exclusively "
            "the full 64-hex envelope header_hash; the supplied value never influences "
            "dedup, conflict, quarantine or audit identity"
        )
    with AdmissionStore(args.db) as store:
        res = store.admit_bytes(
            args.route_id,
            raw,
            recipient_key=recipient,
            sender_pub=sender_pub,
            msg_id_hex=args.msg_id_hex,
        )
    payload = {
        "outcome": res.outcome.value,
        "seq": res.seq,
        "msg_id_hex": res.msg_id_hex,
        "audit_seq": res.audit_seq,
        "epoch": res.epoch,
        "suite_id": res.suite_id,
        "payload_sha3": res.payload_sha3,
        "reason": res.reason,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"Admission outcome={res.outcome.value} seq={res.seq} "
            f"msg_id={res.msg_id_hex} audit_seq={res.audit_seq} reason={res.reason or '-'}"
        )
    return 0


def _cmd_admit_poll(args: argparse.Namespace) -> int:
    with AdmissionStore(args.db) as store:
        records = store.poll_inbox(args.route_id, after_seq=args.after_seq, limit=args.limit)
    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for rec in records:
            (out_dir / f"{rec.seq}_{rec.msg_id_hex}.bin").write_bytes(rec.payload)

    items = [
        {
            "seq": rec.seq,
            "route_id": rec.route_id,
            "msg_id_hex": rec.msg_id_hex,
            "sender_id": rec.sender_id,
            "suite_id": rec.suite_id,
            "payload_sha3": rec.payload_sha3,
            "payload_bytes": len(rec.payload),
            "payload_b64": base64.b64encode(rec.payload).decode("ascii"),
            "admitted_at": rec.admitted_at,
        }
        for rec in records
    ]
    if args.json:
        print(json.dumps({"records": items}, indent=2))
    else:
        print(f"Polled {len(items)} record(s) for route {args.route_id!r}")
        for it in items:
            print(f"  seq={it['seq']} msg_id={it['msg_id_hex']} bytes={it['payload_bytes']}")
    return 0


def _cmd_admit_quarantine(args: argparse.Namespace) -> int:
    with AdmissionStore(args.db) as store:
        entries = store.list_quarantine(args.route_id, after_seq=args.after_seq, limit=args.limit)
    items = [
        {
            "seq": q.seq,
            "route_id": q.route_id,
            "msg_id_hex": q.msg_id_hex,
            "original_sha3": q.original_sha3,
            "conflicting_sha3": q.conflicting_sha3,
            "recorded_at": q.recorded_at,
        }
        for q in entries
    ]
    if args.json:
        print(json.dumps({"entries": items}, indent=2))
    else:
        print(f"Quarantine entries for route {args.route_id!r}: {len(items)}")
        for it in items:
            print(
                f"  seq={it['seq']} msg_id={it['msg_id_hex']} "
                f"orig={str(it['original_sha3'])[:12]}.. conflict={str(it['conflicting_sha3'])[:12]}.."
            )
    return 0


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    with AuditLedger(args.db) as ledger:
        status = ledger.verify_chain(raise_on_error=False)
    payload = {
        "valid": status.valid,
        "total_events": status.total_events,
        "head_seq": status.head_seq,
        "head_hash": status.head_hash,
        "error": status.error,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        state = "VALID" if status.valid else f"INVALID ({status.error})"
        print(
            f"Audit chain: {state} | events={status.total_events} "
            f"| head_seq={status.head_seq} | head_hash={status.head_hash[:16]}..."
        )
    return 0 if status.valid else 1


def _cmd_posture_scan(args: argparse.Namespace) -> int:
    # scan_path recognizes current pqenv-vault-v1/v2 and signed-policy-v1/v2
    # formats and confines dir scans to the resolved target by default.
    report = scan_path(args.target, profile=args.profile)
    if args.cbom_out:
        cbom = export_cyclonedx_cbom(report)
        Path(args.cbom_out).write_text(
            json.dumps(cbom, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    if args.json:
        print(report.to_json(), end="")
    else:
        nothing = [f for f in report.findings if f.finding_id == "SCAN-NOTHING-INSPECTED"]
        if nothing:
            # An empty scan must never read like a clean one.
            _warn(
                "posture scan inspected NOTHING under the target - the score below does not "
                "describe any file (SCAN-NOTHING-INSPECTED)"
            )
            print("!!! SCAN-NOTHING-INSPECTED: no file was inspected; the score is not meaningful !!!")
        print(
            f"Posture Scan [{_term_safe(report.profile)}] target={_term_safe(report.target)} "
            f"score={report.readiness_score}/100 files={report.scanned_files} "
            f"assets={len(report.assets)}"
        )
        print(f"Severity counts: {report.severity_counts}")
        for f in report.findings:
            print(
                f"  [{_term_safe(f.severity)}] {_term_safe(f.finding_id)}: {_term_safe(f.title)} "
                f"({_term_safe(f.file_path)})"
            )
    return 0


def _cmd_tls_probe(args: argparse.Namespace) -> int:
    if args.allow_private:
        # Explicit opt-in, warned; synthetic loopback tests / scoped local admin only.
        _warn(
            "--allow-private: private/loopback/link-local TLS targets are permitted ONLY for "
            "synthetic loopback tests and tightly scoped local administration; never "
            "point this at real internal hosts"
        )
    res = probe_tls_endpoint(
        args.host,
        args.port,
        timeout=args.timeout,
        profile=args.profile,
        server_hostname=args.server_hostname,
        cafile=args.cafile,
        allow_private=args.allow_private,
    )
    if args.json:
        print(res.to_json(), end="")
    else:
        # tls12_fallback may be None (overall deadline exhausted -> unknown).
        print(
            f"TLS Probe [{_term_safe(res.profile)}] {_term_safe(res.host)}:{res.port} -> "
            f"version={_term_safe(res.negotiated_version)} cipher={_term_safe(res.cipher_name)} "
            f"cert_verified={res.cert_verified} tls12_fallback={res.tls12_fallback_accepted}"
        )
        if res.probe_error:
            print(f"Probe error: {_term_safe(res.probe_error)}")
        print(f"PQ KEX: {_term_safe(res.pq_kex_status)}")
        print(f"Epistemic note: {_term_safe(res.epistemic_note)}")
        for f in res.findings:
            print(f"  [{_term_safe(f.severity)}] {_term_safe(f.finding_id)}: {_term_safe(f.title)}")
    return 0


def _cmd_queue_demo(args: argparse.Namespace) -> int:
    spec = get_suite(args.suite)
    # Stable call shape: no arguments, report.to_dict() keys unchanged.
    report = run_adversarial_queue_demo()
    data = report.to_dict()
    data["requested_suite"] = spec.name
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(f"Adversarial Queue Demo (suite context={spec.name}):")
        print(f"  Admitted: {report.admitted_msg_ids}")
        print(f"  Deferred preserved: {report.deferred_preserved_msg_id}")
        print(
            f"  Cutover reissued: {report.cutover_reissued_msg_id} "
            f"(count={report.cutover_reissue_count})"
        )
        print(f"  Invariants verified: {report.invariants_verified}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    from .server import create_server, is_loopback_host

    data_dir = Path(args.data_dir)
    # Fail-closed confinement: --scan-root defaults to the RESOLVED data
    # dir; it can never be None/unconfined (create_server raises ValueError on None).
    scan_root = Path(args.scan_root).resolve() if args.scan_root else data_dir.resolve()
    token = _read_token_secret(
        file_path=args.token_file, env_var=ENV_API_TOKEN, label="API token"
    )
    admin_token = _read_token_secret(
        file_path=args.admin_token_file, env_var=ENV_ADMIN_TOKEN, label="admin token"
    )
    tls_allowlist = list(args.tls_allowlist) if args.tls_allowlist else []
    if not is_loopback_host(args.host):
        # Non-loopback binds are allowed (containers need them) but never silent.
        _warn(
            f"--host {args.host!r} is a NON-LOOPBACK bind: the daemon speaks plaintext HTTP, so "
            "the bearer token, the admin token and every API payload (including decrypted "
            "inbox data) cross the network unencrypted. Bind 127.0.0.1 unless the port is "
            "only reachable through a trusted local path (e.g. docker run -p 127.0.0.1:8443:8443)."
        )
    if args.strict_auth_lockout:
        _warn(
            "--strict-auth-lockout: during a per-IP auth lockout even the CORRECT token is "
            "refused (429); any local process can then lock legitimate clients out for the "
            "lockout duration (trade-off: no brute-force success oracle)."
        )
    if args.allow_private_tls:
        _warn(
            "--allow-private-tls: TLS probes may target private/loopback addresses; enable "
            "ONLY for synthetic loopback tests"
        )
    srv = create_server(
        args.host,
        args.port,
        data_dir=data_dir,
        token=token,
        scan_root=scan_root,
        admin_token=admin_token,
        tls_allowlist=tls_allowlist,
        allow_private_tls=args.allow_private_tls,
        strict_auth_lockout=bool(args.strict_auth_lockout),
    )
    print("SYNTHETIC BETA WORKBENCH - NOT EXTERNALLY AUDITED")
    print(f"PQ-Sentinel listening on {srv.url}")
    print(f"Data dir: {srv.data_dir}")
    print(f"Scan root confinement: {srv.scan_root}")
    if token is None:
        print(f"Generated API token (one-time display): {srv.token}")
    else:
        print("Using operator-supplied API token (from --token-file or environment; not echoed).")
    if admin_token is None:
        # Documented fail-closed choice: no admin token configured → admin routes DISABLED
        # (server answers 503) with a clear warning; no implicit admin credential is generated.
        _warn(
            "no admin token configured (--admin-token-file / PQSENTINEL_ADMIN_TOKEN): ALL "
            "ADMIN ROUTES ARE DISABLED (503) - fail-closed default. Configure an admin token "
            "to enable provisioning/policy/killswitch routes."
        )
    else:
        print("Admin routes enabled (operator-supplied admin token; value not echoed).")
    if not tls_allowlist:
        print("TLS probe endpoint disabled (empty --tls-allowlist).")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down PQ-Sentinel...")
    finally:
        srv.shutdown()
        srv.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the pqenv / PQ-Sentinel CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="pqenv",
        description="PQ-Sentinel (pqenv v2): Post-quantum/hybrid envelope, posture, and admission CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- v1 core commands ---
    p_kg = sub.add_parser("keygen", help="Generate synthetic seed-only keypair(s)")
    p_kg.add_argument("--suite", default="hybrid-mlkem768-x25519")
    p_kg.add_argument("--role", choices=("encrypt", "sign", "both"), default="both")
    p_kg.add_argument("--name", required=True)
    p_kg.add_argument("--out-dir", default=".")
    p_kg.set_defaults(func=_cmd_keygen)

    p_ki = sub.add_parser(
        "keyinfo",
        help="Inspect non-secret metadata of a key file (pqenv-key-v1) or vault (pqenv-vault-v1/v2)",
    )
    p_ki.add_argument("input")
    p_ki.set_defaults(func=_cmd_keyinfo)

    p_seal = sub.add_parser("seal", help="Encrypt and sign a file into a PQEV1 envelope")
    p_seal.add_argument("--sender-key", required=True)
    p_seal.add_argument("--recipient-pub", required=True)
    p_seal.add_argument("--context", default="")
    p_seal.add_argument(
        "--policy",
        required=True,
        help="REQUIRED peer policy JSON file (policy is never optional)",
    )
    p_seal.add_argument("-i", "--input", required=True)
    p_seal.add_argument("-o", "--output", required=True)
    p_seal.set_defaults(func=_cmd_seal)

    p_open = sub.add_parser("open", help="Verify and decrypt a PQEV1 envelope")
    p_open.add_argument("--recipient-key", required=True)
    p_open.add_argument("--sender-pub", required=True)
    p_open.add_argument("--context", default=None)
    p_open.add_argument(
        "--policy",
        required=True,
        help="REQUIRED peer policy JSON file (policy is never optional)",
    )
    p_open.add_argument("--archive-read", action="store_true")
    p_open.add_argument("-i", "--input", required=True)
    p_open.add_argument("-o", "--output", required=True)
    p_open.set_defaults(func=_cmd_open)

    p_insp = sub.add_parser("inspect", help="Inspect non-secret PQEV1 envelope metadata")
    p_insp.add_argument("input")
    p_insp.set_defaults(func=_cmd_inspect)

    p_bench = sub.add_parser("bench", help="Measure overhead and latency across all 4 suites")
    p_bench.add_argument("--iterations", type=int, default=25)
    p_bench.add_argument("--payload-bytes", type=int, default=4096)
    p_bench.set_defaults(func=_cmd_bench)

    # --- v2 vault commands ---
    p_vs = sub.add_parser("vault-seal", help="Encrypt a private key JSON into a pqenv-vault-v2 file")
    p_vs.add_argument("-i", "--input", "--key", dest="input", required=True)
    p_vs.add_argument("-o", "--output", required=True)
    p_vs.add_argument(
        "--passphrase",
        action=_RefusedSecretAction,
        default=None,
        metavar="REFUSED",
        hint="Use --passphrase-file, the PQENV_PASSPHRASE environment variable (stderr warning "
        "emitted), or the interactive prompt.",
        help="REFUSED: secrets on argv are observable (Win32_Process.CommandLine). "
        "Use --passphrase-file / environment / prompt.",
    )
    p_vs.add_argument(
        "--passphrase-file",
        default=None,
        help="PREFERRED: file containing the vault passphrase (ACL-restricted)",
    )
    p_vs.set_defaults(func=_cmd_vault_seal)

    p_vo = sub.add_parser("vault-open", help="Decrypt a pqenv-vault-v1/v2 file to private key JSON")
    p_vo.add_argument("-i", "--input", required=True)
    p_vo.add_argument("-o", "--output", required=True)
    p_vo.add_argument(
        "--passphrase",
        action=_RefusedSecretAction,
        default=None,
        metavar="REFUSED",
        hint="Use --passphrase-file, the PQENV_PASSPHRASE environment variable (stderr warning "
        "emitted), or the interactive prompt.",
        help="REFUSED: secrets on argv are observable (Win32_Process.CommandLine). "
        "Use --passphrase-file / environment / prompt.",
    )
    p_vo.add_argument(
        "--passphrase-file",
        default=None,
        help="PREFERRED: file containing the vault passphrase (ACL-restricted)",
    )
    p_vo.set_defaults(func=_cmd_vault_open)

    p_vp = sub.add_parser("vault-passwd", help="Rotate passphrase on an existing vault file")
    p_vp.add_argument("-i", "--input", required=True)
    p_vp.add_argument(
        "--old-passphrase",
        action=_RefusedSecretAction,
        default=None,
        metavar="REFUSED",
        hint="Use --old-passphrase-file, the PQENV_OLD_PASSPHRASE environment variable "
        "(stderr warning emitted), or the interactive prompt.",
        help="REFUSED: secrets on argv are observable. Use --old-passphrase-file / env / prompt.",
    )
    p_vp.add_argument("--old-passphrase-file", default=None)
    p_vp.add_argument(
        "--new-passphrase",
        action=_RefusedSecretAction,
        default=None,
        metavar="REFUSED",
        hint="Use --new-passphrase-file, the PQENV_NEW_PASSPHRASE environment variable "
        "(stderr warning emitted), or the interactive prompt.",
        help="REFUSED: secrets on argv are observable. Use --new-passphrase-file / env / prompt.",
    )
    p_vp.add_argument("--new-passphrase-file", default=None)
    p_vp.set_defaults(func=_cmd_vault_passwd)

    # --- v2 streaming envelope commands ---
    p_ss = sub.add_parser("stream-seal", help="Encrypt and sign a file into a PQEV2 streaming envelope")
    p_ss.add_argument("--sender-key", required=True)
    p_ss.add_argument("--recipient-pub", required=True)
    p_ss.add_argument("--context", default="")
    p_ss.add_argument(
        "--policy",
        required=True,
        help="REQUIRED peer policy JSON file (policy is never optional)",
    )
    p_ss.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE)
    p_ss.add_argument("--expires-in", type=int, default=None)
    p_ss.add_argument("--expires-at", type=int, default=None)
    p_ss.add_argument("--msg-id", default=None, help="Optional 32-char hex (16-byte) message ID")
    p_ss.add_argument("-i", "--input", required=True)
    p_ss.add_argument("-o", "--output", required=True)
    p_ss.set_defaults(func=_cmd_stream_seal)

    p_so = sub.add_parser("stream-open", help="Verify and stream-decrypt a PQEV2 envelope")
    p_so.add_argument("--recipient-key", required=True)
    p_so.add_argument("--sender-pub", required=True)
    p_so.add_argument("--context", default=None)
    p_so.add_argument(
        "--policy",
        required=True,
        help="REQUIRED peer policy JSON file (policy is never optional)",
    )
    p_so.add_argument("--archive-read", action="store_true")
    p_so.add_argument("--max-clock-skew", type=int, default=300)
    p_so.add_argument("-i", "--input", required=True)
    p_so.add_argument(
        "-o",
        "--output",
        required=True,
        help="Decrypted plaintext output file. Written via a temp file and atomic replace; on "
        "Windows it keeps a user-only DACL (icacls /inheritance:r, current user full control), so "
        "other accounts cannot read it until you relax the ACL. A hard kill can leave a .pqtmp "
        "temp (report-only helper: pqenv.find_stale_secret_temp_files).",
    )
    p_so.set_defaults(func=_cmd_stream_open)

    p_si = sub.add_parser("stream-inspect", help="Inspect non-secret PQEV2 stream metadata")
    p_si.add_argument("input")
    p_si.set_defaults(func=_cmd_stream_inspect)

    # --- v2 signed policy & killswitch (pqenv-signed-policy-v2, route-bound) ---
    p_ps = sub.add_parser(
        "policy-sign", help="Sign a PeerPolicy snapshot for one route (pqenv-signed-policy-v2)"
    )
    p_ps.add_argument("--admin-key", required=True)
    p_ps.add_argument("--route-id", required=True, help="REQUIRED: bundle is bound to this route")
    p_ps.add_argument(
        "--policy",
        default=None,
        help="Policy JSON file; if omitted an explicit epoch-1 default policy with "
        "policy_id==route_id is signed (announced on stderr)",
    )
    p_ps.add_argument("--required-context", default=None)
    p_ps.add_argument("--reason", default="")
    p_ps.add_argument("-o", "--output", required=True)
    p_ps.set_defaults(func=_cmd_policy_sign)

    p_pv = sub.add_parser("policy-verify", help="Verify a signed policy bundle (v2, route-bound)")
    p_pv.add_argument("input")
    p_pv.add_argument("--admin-pub", required=True)
    p_pv.add_argument("--route-id", required=True, help="REQUIRED: must match the signed route_id")
    p_pv.add_argument(
        "--current-epoch",
        type=_nonnegative_int,
        required=True,
        help="REQUIRED: strict semantics - bundle epoch must be > current-epoch "
        "(fail-closed; nonnegative integer, negatives rejected at parse time)",
    )
    p_pv.add_argument(
        "--max-clock-skew",
        type=_nonnegative_int,
        required=True,
        help="REQUIRED: enforce issued_at freshness within now +/- SKEW "
        "seconds. Nonnegative integer; omitting this flag or passing a negative value "
        "is a parse error (exit 2) - freshness is NEVER optional on this path.",
    )
    p_pv.add_argument("--json", action="store_true")
    p_pv.set_defaults(func=_cmd_policy_verify)

    p_pk = sub.add_parser(
        "policy-killswitch", help="Issue signed epoch+1 suite retirement bundle (v2, route-bound)"
    )
    p_pk.add_argument("--admin-key", required=True)
    p_pk.add_argument("--route-id", required=True, help="REQUIRED: must equal the policy's policy_id")
    p_pk.add_argument("--suite", required=True)
    p_pk.add_argument("--reason", required=True)
    p_pk_source = p_pk.add_mutually_exclusive_group(required=True)
    p_pk_source.add_argument("--policy", default=None, help="Current policy JSON snapshot file")
    p_pk_source.add_argument("--bundle", default=None, help="Current signed bundle file (v2)")
    p_pk.add_argument(
        "--allow-archive-read",
        action="store_true",
        help="EXPLICIT opt-in (warning emitted): killed suite stays readable in archive mode",
    )
    p_pk.add_argument("-o", "--output", required=True)
    p_pk.set_defaults(func=_cmd_policy_killswitch)

    p_pa = sub.add_parser(
        "policy-apply",
        help="Apply a v2 signed policy bundle to a route using STORE-PINNED admin trust",
    )
    p_pa.add_argument("--db", required=True)
    p_pa.add_argument("--route-id", required=True)
    p_pa.add_argument("-i", "--input", required=True, help="pqenv-signed-policy-v2 bundle file")
    p_pa.set_defaults(func=_cmd_policy_apply)

    # --- v2 admission & audit ---
    p_ap = sub.add_parser("admit-provision", help="Provision a route in the admission store")
    p_ap.add_argument("--db", required=True)
    p_ap.add_argument("--route-id", required=True)
    p_ap.add_argument("--sender-pub", default=None)
    p_ap.add_argument("--sender-id", default=None)
    p_ap.add_argument("--recipient-pub", default=None)
    p_ap.add_argument("--recipient-id", default=None)
    p_ap.add_argument("--context", default="")
    p_ap.add_argument(
        "--admin-pub",
        required=True,
        help="REQUIRED admin SIGNING public-key JSON (store-pinned trust anchor)",
    )
    p_ap.add_argument(
        "--policy",
        required=True,
        help="REQUIRED initial policy JSON file (store enforces epoch==1 and policy_id==route_id)",
    )
    p_ap.set_defaults(func=_cmd_admit_provision)

    p_ad = sub.add_parser("admit-deliver", help="Admit a PQEV1 envelope into a provisioned route")
    p_ad.add_argument("--db", required=True)
    p_ad.add_argument("--route-id", required=True)
    p_ad.add_argument("--recipient-key", required=True)
    p_ad.add_argument("--sender-pub", required=True)
    p_ad.add_argument("-i", "--input", required=True)
    p_ad.add_argument(
        "--msg-id",
        "--msg-id-hex",
        dest="msg_id_hex",
        default=None,
        help="DEPRECATED ignored metadata (warning emitted); dedup uses the full header_hash",
    )
    p_ad.add_argument("--json", action="store_true")
    p_ad.set_defaults(func=_cmd_admit_deliver)

    p_apl = sub.add_parser("admit-poll", help="Poll admitted records from a route inbox")
    p_apl.add_argument("--db", required=True)
    p_apl.add_argument("--route-id", required=True)
    p_apl.add_argument("--after-seq", type=int, default=0)
    p_apl.add_argument("--limit", type=int, default=100)
    p_apl.add_argument("--out-dir", default=None)
    p_apl.add_argument("--json", action="store_true")
    p_apl.set_defaults(func=_cmd_admit_poll)

    p_aq = sub.add_parser("admit-quarantine", help="List conflict-quarantine entries for a route")
    p_aq.add_argument("--db", required=True)
    p_aq.add_argument("--route-id", required=True)
    p_aq.add_argument("--after-seq", type=int, default=0)
    p_aq.add_argument("--limit", type=int, default=100)
    p_aq.add_argument("--json", action="store_true")
    p_aq.set_defaults(func=_cmd_admit_quarantine)

    p_av = sub.add_parser("audit-verify", help="Verify SHA3-256 hash-chained audit ledger")
    p_av.add_argument("--db", required=True)
    p_av.add_argument("--json", action="store_true")
    p_av.set_defaults(func=_cmd_audit_verify)

    # --- v2 posture, TLS probe, queue demo, daemon ---
    p_pscan = sub.add_parser("posture-scan", help="Scan path for PQ posture & export CycloneDX CBOM")
    p_pscan.add_argument("--target", default=".")
    p_pscan.add_argument("--profile", default="nsa-pp-26-4956")
    p_pscan.add_argument("--cbom-out", default=None)
    p_pscan.add_argument("--json", action="store_true")
    p_pscan.set_defaults(func=_cmd_posture_scan)

    p_tls = sub.add_parser("tls-probe", help="Probe a live TLS endpoint for PQ readiness")
    p_tls.add_argument("--host", required=True)
    p_tls.add_argument("--port", type=_tcp_port, default=443, help="TCP port 1..65535")
    p_tls.add_argument("--profile", default="nsa-pp-26-4956")
    p_tls.add_argument("--cafile", default=None)
    p_tls.add_argument("--server-hostname", default=None)
    p_tls.add_argument(
        "--timeout",
        type=_probe_timeout,
        default=5.0,
        help="ONE overall deadline in seconds for the whole probe, finite, 0 < t <= 120",
    )
    p_tls.add_argument(
        "--allow-private",
        action="store_true",
        help="EXPLICIT opt-in (warning emitted): allow private/loopback targets - synthetic "
        "loopback tests only",
    )
    p_tls.add_argument("--json", action="store_true")
    p_tls.set_defaults(func=_cmd_tls_probe)

    p_qd = sub.add_parser("queue-demo", help="Run adversarial untrusted queue broker simulation")
    p_qd.add_argument("--suite", default="hybrid-mlkem1024-p384")
    p_qd.add_argument("--json", action="store_true")
    p_qd.set_defaults(func=_cmd_queue_demo)

    p_srv = sub.add_parser("serve", help="Start authenticated PQ-Sentinel web console & JSON API")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8443)
    p_srv.add_argument("--data-dir", default="./pqsentinel-data")
    p_srv.add_argument(
        "--scan-root",
        default=None,
        help="Posture-scan confinement root; defaults to the resolved --data-dir "
        "(never None/unconfined)",
    )
    p_srv.add_argument(
        "--token",
        action=_RefusedSecretAction,
        default=None,
        metavar="REFUSED",
        hint="Use --token-file, the PQSENTINEL_TOKEN environment variable (stderr warning "
        "emitted), or omit it to auto-generate a one-time-display token.",
        help="REFUSED: secrets on argv are observable. Use --token-file / environment.",
    )
    p_srv.add_argument(
        "--token-file",
        default=None,
        help="PREFERRED: file containing the API bearer token (ACL-restricted)",
    )
    p_srv.add_argument(
        "--admin-token",
        action=_RefusedSecretAction,
        default=None,
        metavar="REFUSED",
        hint="Use --admin-token-file or the PQSENTINEL_ADMIN_TOKEN environment variable "
        "(stderr warning emitted).",
        help="REFUSED: secrets on argv are observable. Use --admin-token-file / environment.",
    )
    p_srv.add_argument(
        "--admin-token-file",
        default=None,
        help="PREFERRED: file containing the admin token; if no admin token is configured, "
        "admin routes are DISABLED (fail-closed, 503)",
    )
    p_srv.add_argument(
        "--tls-allowlist",
        action="append",
        default=[],
        metavar="HOST:PORT",
        help="Repeatable exact lowercase host:port TLS-probe allowlist (default empty = disabled)",
    )
    p_srv.add_argument(
        "--allow-private-tls",
        action="store_true",
        help="EXPLICIT opt-in (warning emitted): allow private/loopback TLS probe targets",
    )
    p_srv.add_argument(
        "--strict-auth-lockout",
        action="store_true",
        help="Opt-in (warning emitted): during a per-IP auth lockout refuse even the correct "
        "bearer token (no brute-force success oracle; enables local lockout DoS)",
    )
    p_srv.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for `pqenv`.

    Expected input errors (typed pqenv errors, malformed JSON, missing fields, invalid
    values, I/O failures) are converted to concise one-line CLI errors with exit code 1
    — never raw tracebacks and never absolute-path disclosure. Unexpected exceptions
    (implementation bugs) intentionally propagate so they stay visible.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except PQEnvError as exc:
        print(f"pqenv error: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        # Malformed JSON input: concise, no document content, no traceback.
        print(
            f"pqenv error: invalid JSON input: {exc.msg} "
            f"(line {exc.lineno} column {exc.colno})",
            file=sys.stderr,
        )
        return 1
    except KeyError as exc:
        # Expected from malformed policy/key JSON structures; converted, never raw.
        missing = exc.args[0] if exc.args else "?"
        print(f"pqenv error: malformed input: missing field {missing!r}", file=sys.stderr)
        return 1
    except (TypeError, ValueError) as exc:
        print(f"pqenv error: invalid input: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        # Generic message: no absolute-path disclosure in client-facing output.
        detail = exc.strerror or type(exc).__name__
        print(f"pqenv error: I/O failure: {detail} ({type(exc).__name__})", file=sys.stderr)
        return 1
    # Unexpected exception types propagate with a traceback (bugs must stay visible).


if __name__ == "__main__":
    sys.exit(main())
