"""PQEV2 chunked authenticated streaming envelope (`MAGIC_V2 = b"PQEV2\\x00"`).

Binary wire layout (all integers big-endian unsigned):
  HEADER_BYTES:
    magic[6]         = b"PQEV2\\x00"
    suite_id[2]      = u16 BE
    flags[2]         = u16 BE (0x0000)
    sender_id[32]    = sender signing key_id
    recipient_id[32] = recipient encryption key_id
    msg_id[16]       = 128-bit message ID (OS CSPRNG if omitted)
    issued_at[8]     = u64 BE UTC epoch seconds
    expires_at[8]    = u64 BE UTC epoch seconds (0 = no expiry, else > issued_at)
    chunk_size[4]    = u32 BE (4096..1048576)
    context_len[2]   = u16 BE (0..1024)
    context[context_len]
    ct_pq_len[2]     = u16 BE (exact suite ML-KEM ciphertext length)
    ct_pq[ct_pq_len]
    ct_cl_len[2]     = u16 BE (exact suite classical ephemeral pk length; 0 if PQ-only)
    ct_cl[ct_cl_len]
  CHUNK_RECORDS (1 or more; empty file produces 1 chunk with chunk_idx=0, is_final=1, pt=b""):
    chunk_idx[4]     = u32 BE (0, 1, 2, ...)
    is_final[1]      = u8 (0 or 1; must be 1 on exact last chunk)
    ct_chunk_len[4]  = u32 BE (16 .. chunk_size + 16)
    ct_chunk[ct_chunk_len] = AEAD.encrypt(aead_key, chunk_nonce, chunk_pt, aad)
      where:
        header_hash  = SHA3-256(HEADER_BYTES)
        chunk_nonce  = SHA3-256(base_nonce || u32_be(chunk_idx) || u8(is_final))[:12]
        aad          = header_hash || u32_be(chunk_idx) || u8(is_final)
  SIGNATURE_SECTION:
    body_digest      = SHA3-256(HEADER_BYTES || u32_be(chunk_count) || all chunk records)
    sig_pq_len[2]    = u16 BE
    sig_pq           = ML-DSA.Sign(sk_pq, body_digest, context=b"pqenv-v2-stream:" + u16_be(suite_id))
    sig_cl_len[2]    = u16 BE
    sig_cl           = Classical.Sign(sk_cl, b"pqenv-v2-stream:" + u16_be(suite_id) + body_digest)

Fail-closed gates on `seal_stream`/`open_stream`:
  0. An explicit `policy` is REQUIRED (`policy=None` raises PolicyViolationError)
     and key arguments are role-validated with `isinstance` (KeyValidationError)
     BEFORE any parsing, crypto, file creation, or plaintext output.

File-output and key hardening:
  - Both directions write through the shared `keys._SecretFileWriter`:
    O_EXCL sibling temp `.<out>.tmp.<pid>.<rand>.pqtmp`, fsync, atomic replace.
  - `open_stream` applies the restrictive ACL (`keys._apply_restrictive_acl`) to
    the EMPTY temp before the first plaintext byte. Because the temp is
    renamed into place, the published plaintext keeps that user-only DACL on
    Windows (mode 0o600 on POSIX). It is deliberately not relaxed after publish.
  - Any exit without publish - including `KeyboardInterrupt`/`SystemExit` -
    zero-fills (best effort, through the open descriptor) and unlinks the temp
    this call created. A hard process kill or power loss can still
    leave a `.pqtmp` (see `keys.find_stale_secret_temp_files`).
  - Keys must carry the registry suite parsed from the header.
"""

from __future__ import annotations

import hashlib
import os
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidSignature, InvalidTag

from .combiner import derive_aead_key_and_nonce
from .envelope import (
    _key_suite,
    _require_suite_match,
    _validate_key_role,
    context_to_bytes,
    decapsulate_classical,
    encapsulate_classical,
    make_aead,
    sign_classical_message,
    verify_classical_message,
)
from .errors import (
    AdmissionError,
    AuthenticationError,
    DecryptionError,
    EnvelopeFormatError,
    PolicyViolationError,
)
from . import keys as _keys
from .keys import (
    STREAM_TEMP_SUFFIX,
    EncryptionKeyPair,
    EncryptionPublicKey,
    SigningKeyPair,
    SigningPublicKey,
    _SecretFileWriter,
)
from .policy import PeerPolicy, PolicyDecision
from .suites import SUITE_BY_ID, SuiteSpec

MAGIC_V2 = b"PQEV2\x00"
V2_FLAGS = 0x0000
MIN_CHUNK_SIZE = 4096
MAX_CHUNK_SIZE = 1048576
DEFAULT_CHUNK_SIZE = 65536
MAX_CONTEXT_BYTES = 1024
AEAD_TAG_LEN = 16
MSG_ID_LEN = 16
STREAM_SIG_DOMAIN = b"pqenv-v2-stream:"
_FIXED_HEADER_LEN = 112  # magic(6)+suite(2)+flags(2)+sender(32)+recip(32)+msg_id(16)+issued(8)+expires(8)+chunk(4)+ctx_len(2)
_HASH_IO_SLICE = 65536


@dataclass(frozen=True, slots=True)
class StreamEnvelopeInfo:
    """Non-secret metadata extracted from a `PQEV2` streaming envelope."""

    suite: SuiteSpec
    flags: int
    sender_id: bytes
    recipient_id: bytes
    msg_id: bytes
    issued_at: int
    expires_at: int
    chunk_size: int
    context: bytes
    ct_pq_len: int
    ct_cl_len: int
    chunk_count: int
    plaintext_len: int
    sig_pq_len: int
    sig_cl_len: int
    total_bytes: int
    header_hash: bytes
    body_digest: bytes
    policy_decision: PolicyDecision | None = None

    @property
    def sender_id_hex(self) -> str:
        return self.sender_id.hex()

    @property
    def recipient_id_hex(self) -> str:
        return self.recipient_id.hex()

    @property
    def msg_id_hex(self) -> str:
        return self.msg_id.hex()

    @property
    def overhead_bytes(self) -> int:
        return self.total_bytes - self.plaintext_len


@dataclass(frozen=True, slots=True)
class _ParsedStreamHeader:
    suite: SuiteSpec
    flags: int
    sender_id: bytes
    recipient_id: bytes
    msg_id: bytes
    issued_at: int
    expires_at: int
    chunk_size: int
    context: bytes
    ct_pq: bytes
    ct_cl: bytes
    header_bytes: bytes
    header_hash: bytes
    chunks_offset: int


@dataclass(frozen=True, slots=True)
class _ScannedStream:
    header: _ParsedStreamHeader
    chunk_count: int
    plaintext_len: int
    chunks_end_offset: int
    body_digest: bytes
    sig_pq: bytes
    sig_cl: bytes
    total_bytes: int


def _stream_sig_context(suite: SuiteSpec) -> bytes:
    return STREAM_SIG_DOMAIN + struct.pack(">H", int(suite.suite_id))


def _stream_sig_message(suite: SuiteSpec, body_digest: bytes) -> bytes:
    return _stream_sig_context(suite) + body_digest


def _chunk_nonce(base_nonce: bytes, chunk_idx: int, is_final: int) -> bytes:
    h = hashlib.sha3_256()
    h.update(base_nonce)
    h.update(struct.pack(">IB", chunk_idx, is_final))
    return h.digest()[:12]


def _chunk_aad(header_hash: bytes, chunk_idx: int, is_final: int) -> bytes:
    return header_hash + struct.pack(">IB", chunk_idx, is_final)


def _read_exact(f: BinaryIO, n: int, what: str) -> bytes:
    if n == 0:
        return b""
    data = f.read(n)
    if len(data) != n:
        raise EnvelopeFormatError(f"Truncated {what}: expected {n} bytes, got {len(data)}")
    return data


def _stream_writer(out_p: Path, *, restrict_acl: bool) -> _SecretFileWriter:
    """Shared temp writer for both stream directions.

    `restrict_acl=True` (decrypted plaintext) applies `keys._apply_restrictive_acl`
    to the EMPTY temp before the first plaintext byte. The function is
    resolved at call time. Cleanup on any non-published exit, including
    `KeyboardInterrupt`, goes through the open descriptor.
    """
    acl = _keys._apply_restrictive_acl if restrict_acl else None
    return _SecretFileWriter(out_p, suffix=STREAM_TEMP_SUFFIX, os_mod=os, acl=acl)


def _parse_stream_header(f: BinaryIO) -> _ParsedStreamHeader:
    prefix = f.read(_FIXED_HEADER_LEN)
    if len(prefix) < _FIXED_HEADER_LEN:
        raise EnvelopeFormatError(f"Stream header too short ({len(prefix)} bytes)")
    if prefix[:6] != MAGIC_V2:
        raise EnvelopeFormatError("Invalid stream envelope magic header")

    (
        suite_id_raw,
        flags,
        sender_id,
        recipient_id,
        msg_id,
        issued_at,
        expires_at,
        chunk_size,
        context_len,
    ) = struct.unpack(">HH32s32s16sQQIH", prefix[6:])

    if flags != V2_FLAGS:
        raise EnvelopeFormatError(f"Unsupported non-zero stream flags: 0x{flags:04x}")
    suite = SUITE_BY_ID.get(suite_id_raw)
    if suite is None:
        raise EnvelopeFormatError(f"Unknown suite_id in stream envelope: 0x{suite_id_raw:04x}")
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise EnvelopeFormatError(
            f"Invalid stream chunk_size {chunk_size} (must be {MIN_CHUNK_SIZE}..{MAX_CHUNK_SIZE})"
        )
    if expires_at != 0 and expires_at <= issued_at:
        raise EnvelopeFormatError(
            f"Invalid stream expiry: expires_at ({expires_at}) <= issued_at ({issued_at})"
        )
    if context_len > MAX_CONTEXT_BYTES:
        raise EnvelopeFormatError(
            f"Context exceeds maximum length ({context_len} > {MAX_CONTEXT_BYTES})"
        )

    context = _read_exact(f, context_len, "context")

    ct_pq_len_raw = _read_exact(f, 2, "ct_pq_len")
    (ct_pq_len,) = struct.unpack(">H", ct_pq_len_raw)
    if ct_pq_len != suite.kem_pq_ct_len:
        raise EnvelopeFormatError(
            f"Invalid {suite.pq_kem} ciphertext length: got {ct_pq_len}, expected {suite.kem_pq_ct_len}"
        )
    ct_pq = _read_exact(f, ct_pq_len, "ct_pq")

    ct_cl_len_raw = _read_exact(f, 2, "ct_cl_len")
    (ct_cl_len,) = struct.unpack(">H", ct_cl_len_raw)
    if ct_cl_len != suite.kem_cl_ct_len:
        raise EnvelopeFormatError(
            f"Invalid classical KEM ciphertext length: got {ct_cl_len}, expected {suite.kem_cl_ct_len}"
        )
    ct_cl = _read_exact(f, ct_cl_len, "ct_cl")

    chunks_offset = f.tell()
    header_bytes = b"".join(
        [
            prefix,
            context,
            ct_pq_len_raw,
            ct_pq,
            ct_cl_len_raw,
            ct_cl,
        ]
    )
    header_hash = hashlib.sha3_256(header_bytes).digest()
    return _ParsedStreamHeader(
        suite=suite,
        flags=flags,
        sender_id=sender_id,
        recipient_id=recipient_id,
        msg_id=msg_id,
        issued_at=issued_at,
        expires_at=expires_at,
        chunk_size=chunk_size,
        context=context,
        ct_pq=ct_pq,
        ct_cl=ct_cl,
        header_bytes=header_bytes,
        header_hash=header_hash,
        chunks_offset=chunks_offset,
    )


def _scan_stream_after_header(f: BinaryIO, header: _ParsedStreamHeader) -> _ScannedStream:
    suite = header.suite
    expected_idx = 0
    plaintext_len = 0

    while True:
        if expected_idx > 0xFFFFFFFF:
            raise EnvelopeFormatError("Stream chunk_count exceeds u32 maximum")
        chunk_hdr = _read_exact(f, 9, "chunk header")
        c_idx, is_final, ct_chunk_len = struct.unpack(">IBI", chunk_hdr)
        if c_idx != expected_idx:
            raise EnvelopeFormatError(
                f"Non-sequential chunk index: expected {expected_idx}, got {c_idx}"
            )
        if is_final not in (0, 1):
            raise EnvelopeFormatError(f"Invalid chunk is_final flag: {is_final}")
        if ct_chunk_len < AEAD_TAG_LEN or ct_chunk_len > header.chunk_size + AEAD_TAG_LEN:
            raise EnvelopeFormatError(
                f"Invalid chunk ciphertext length {ct_chunk_len} for chunk_size {header.chunk_size}"
            )

        # Read chunk payload in bounded slices to verify EOF/truncation without extra seeks
        remaining = ct_chunk_len
        while remaining > 0:
            slice_len = min(remaining, _HASH_IO_SLICE)
            _read_exact(f, slice_len, "chunk ciphertext")
            remaining -= slice_len

        plaintext_len += ct_chunk_len - AEAD_TAG_LEN
        expected_idx += 1
        if is_final == 1:
            break

    chunk_count = expected_idx
    chunks_end_offset = f.tell()

    (sig_pq_len,) = struct.unpack(">H", _read_exact(f, 2, "sig_pq_len"))
    if sig_pq_len != suite.sig_pq_len:
        raise EnvelopeFormatError(
            f"Invalid {suite.pq_sig} signature length: got {sig_pq_len}, expected {suite.sig_pq_len}"
        )
    sig_pq = _read_exact(f, sig_pq_len, "sig_pq")

    (sig_cl_len,) = struct.unpack(">H", _read_exact(f, 2, "sig_cl_len"))
    if sig_cl_len != suite.sig_cl_len:
        raise EnvelopeFormatError(
            f"Invalid classical signature length: got {sig_cl_len}, expected {suite.sig_cl_len}"
        )
    sig_cl = _read_exact(f, sig_cl_len, "sig_cl")

    if f.read(1) != b"":
        raise EnvelopeFormatError("Trailing bytes after stream signature section")
    total_bytes = f.tell()

    # Compute running SHA3-256 over (HEADER_BYTES || u32_be(chunk_count) || all chunk records)
    hasher = hashlib.sha3_256()
    hasher.update(header.header_bytes)
    hasher.update(struct.pack(">I", chunk_count))
    f.seek(header.chunks_offset)
    remaining = chunks_end_offset - header.chunks_offset
    while remaining > 0:
        piece = _read_exact(f, min(remaining, _HASH_IO_SLICE), "chunk records")
        hasher.update(piece)
        remaining -= len(piece)
    body_digest = hasher.digest()

    return _ScannedStream(
        header=header,
        chunk_count=chunk_count,
        plaintext_len=plaintext_len,
        chunks_end_offset=chunks_end_offset,
        body_digest=body_digest,
        sig_pq=sig_pq,
        sig_cl=sig_cl,
        total_bytes=total_bytes,
    )


def _info_from_scanned(
    scanned: _ScannedStream,
    *,
    policy_decision: PolicyDecision | None = None,
) -> StreamEnvelopeInfo:
    h = scanned.header
    return StreamEnvelopeInfo(
        suite=h.suite,
        flags=h.flags,
        sender_id=h.sender_id,
        recipient_id=h.recipient_id,
        msg_id=h.msg_id,
        issued_at=h.issued_at,
        expires_at=h.expires_at,
        chunk_size=h.chunk_size,
        context=h.context,
        ct_pq_len=len(h.ct_pq),
        ct_cl_len=len(h.ct_cl),
        chunk_count=scanned.chunk_count,
        plaintext_len=scanned.plaintext_len,
        sig_pq_len=len(scanned.sig_pq),
        sig_cl_len=len(scanned.sig_cl),
        total_bytes=scanned.total_bytes,
        header_hash=h.header_hash,
        body_digest=scanned.body_digest,
        policy_decision=policy_decision,
    )


def inspect_stream(in_path: str | Path) -> StreamEnvelopeInfo:
    """Parse and validate `PQEV2` framing metadata without decrypting or needing any keys."""
    p = Path(in_path)
    with p.open("rb") as f:
        header = _parse_stream_header(f)
        scanned = _scan_stream_after_header(f, header)
    return _info_from_scanned(scanned)


def seal_stream(
    in_path: str | Path,
    out_path: str | Path,
    *,
    sender: SigningKeyPair,
    recipient: EncryptionPublicKey,
    context: bytes | str = b"",
    msg_id: bytes | None = None,
    issued_at: int | None = None,
    expires_at: int | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    policy: PeerPolicy | None = None,
) -> StreamEnvelopeInfo:
    """Encrypt and authenticate a file at `in_path` into a `PQEV2` streaming envelope at `out_path`.

    Fail-closed: `policy` is REQUIRED (`None` raises
    PolicyViolationError before any crypto or file output) and key roles are
    strictly validated (KeyValidationError) at this boundary.
    """
    # Fail closed when no policy is supplied — before any crypto or file output.
    if policy is None:
        raise PolicyViolationError(
            "seal_stream requires an explicit PeerPolicy; policy=None is refused "
            "(fail-closed). Pass PeerPolicy.default(policy_id=...) "
            "for ordinary local use."
        )
    # Strict key-role validation at the seal boundary.
    _validate_key_role(sender, SigningKeyPair, func="seal_stream", role="sender")
    _validate_key_role(recipient, EncryptionPublicKey, func="seal_stream", role="recipient")
    # Both keys must carry the identical registry suite.
    _require_suite_match(_key_suite(recipient), "recipient", sender=sender)
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int):
        raise EnvelopeFormatError("chunk_size must be an int")
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise EnvelopeFormatError(
            f"chunk_size must be in {MIN_CHUNK_SIZE}..{MAX_CHUNK_SIZE}, got {chunk_size}"
        )

    ctx_bytes = context_to_bytes(context, "Context", MAX_CONTEXT_BYTES)

    if msg_id is None:
        msg_id_bytes = os.urandom(MSG_ID_LEN)
    else:
        if not isinstance(msg_id, (bytes, bytearray)) or len(msg_id) != MSG_ID_LEN:
            raise EnvelopeFormatError(f"msg_id must be exactly {MSG_ID_LEN} bytes")
        msg_id_bytes = bytes(msg_id)

    issued_val = int(time.time()) if issued_at is None else int(issued_at)
    expires_val = 0 if expires_at is None else int(expires_at)
    if issued_val < 0 or issued_val > 0xFFFFFFFFFFFFFFFF:
        raise EnvelopeFormatError("issued_at out of u64 range")
    if expires_val < 0 or expires_val > 0xFFFFFFFFFFFFFFFF:
        raise EnvelopeFormatError("expires_at out of u64 range")
    if expires_val != 0 and expires_val <= issued_val:
        raise EnvelopeFormatError(
            f"expires_at ({expires_val}) must be 0 or strictly greater than issued_at ({issued_val})"
        )

    suite = recipient.suite
    policy_decision: PolicyDecision = policy.check_seal(
        int(suite.suite_id), sender.key_id_hex, recipient.key_id_hex, ctx_bytes
    )

    in_p = Path(in_path)
    out_p = Path(out_path)
    in_size = in_p.stat().st_size
    expected_chunk_count = 1 if in_size == 0 else (in_size + chunk_size - 1) // chunk_size
    if expected_chunk_count > 0xFFFFFFFF:
        raise EnvelopeFormatError("Input file requires more than u32 chunk_count")

    # 1. Encapsulate PQ + optional classical KEM
    ss_pq, ct_pq = recipient.pq_object().encapsulate()
    ss_cl, ct_cl = encapsulate_classical(recipient)

    # 2. Construct HEADER_BYTES and header_hash
    header_bytes = b"".join(
        [
            MAGIC_V2,
            struct.pack(
                ">HH32s32s16sQQIH",
                int(suite.suite_id),
                V2_FLAGS,
                sender.key_id,
                recipient.key_id,
                msg_id_bytes,
                issued_val,
                expires_val,
                chunk_size,
                len(ctx_bytes),
            ),
            ctx_bytes,
            struct.pack(">H", len(ct_pq)),
            ct_pq,
            struct.pack(">H", len(ct_cl)),
            ct_cl,
        ]
    )
    header_hash = hashlib.sha3_256(header_bytes).digest()

    # 3. Derive AEAD key & base nonce
    aead_key, base_nonce = derive_aead_key_and_nonce(
        suite=suite,
        ss_pq=ss_pq,
        ss_cl=ss_cl,
        pk_pq=recipient.pk_pq,
        ct_pq=ct_pq,
        pk_cl=recipient.pk_cl,
        ct_cl=ct_cl,
        sender_id=sender.key_id,
        recipient_id=recipient.key_id,
        header_hash=header_hash,
    )
    aead = make_aead(suite, aead_key)

    # Shared temp writer (fsync, atomic replace, cleanup); ciphertext temp needs no ACL.
    writer = _stream_writer(out_p, restrict_acl=False)
    with writer:
        writer.open()
        writer.write(header_bytes)

        body_hasher = hashlib.sha3_256()
        body_hasher.update(header_bytes)
        body_hasher.update(struct.pack(">I", expected_chunk_count))

        total_bytes = len(header_bytes)
        plaintext_len = 0
        chunk_idx = 0

        with in_p.open("rb") as rf:
            current = rf.read(chunk_size)
            if not current:
                # Empty file -> exactly 1 empty final chunk
                chunk_nonce = _chunk_nonce(base_nonce, 0, 1)
                aad = _chunk_aad(header_hash, 0, 1)
                ct_chunk = aead.encrypt(chunk_nonce, b"", aad)
                record_hdr = struct.pack(">IBI", 0, 1, len(ct_chunk))
                writer.write(record_hdr)
                writer.write(ct_chunk)
                body_hasher.update(record_hdr)
                body_hasher.update(ct_chunk)
                total_bytes += len(record_hdr) + len(ct_chunk)
                chunk_idx = 1
            else:
                while current:
                    nxt = rf.read(chunk_size)
                    is_final = 1 if not nxt else 0
                    chunk_nonce = _chunk_nonce(base_nonce, chunk_idx, is_final)
                    aad = _chunk_aad(header_hash, chunk_idx, is_final)
                    ct_chunk = aead.encrypt(chunk_nonce, current, aad)
                    record_hdr = struct.pack(">IBI", chunk_idx, is_final, len(ct_chunk))
                    writer.write(record_hdr)
                    writer.write(ct_chunk)
                    body_hasher.update(record_hdr)
                    body_hasher.update(ct_chunk)
                    total_bytes += len(record_hdr) + len(ct_chunk)
                    plaintext_len += len(current)
                    chunk_idx += 1
                    current = nxt

        if chunk_idx != expected_chunk_count:
            raise EnvelopeFormatError(
                f"Input file size changed concurrently during seal_stream "
                f"(expected {expected_chunk_count} chunks, got {chunk_idx})"
            )

        body_digest = body_hasher.digest()
        sig_pq = sender.pq_object().sign(body_digest, context=_stream_sig_context(suite))
        sig_cl = sign_classical_message(sender, _stream_sig_message(suite, body_digest))

        sig_section = b"".join(
            [
                struct.pack(">H", len(sig_pq)),
                sig_pq,
                struct.pack(">H", len(sig_cl)),
                sig_cl,
            ]
        )
        writer.write(sig_section)
        total_bytes += len(sig_section)
        writer.commit()

    return StreamEnvelopeInfo(
        suite=suite,
        flags=V2_FLAGS,
        sender_id=sender.key_id,
        recipient_id=recipient.key_id,
        msg_id=msg_id_bytes,
        issued_at=issued_val,
        expires_at=expires_val,
        chunk_size=chunk_size,
        context=ctx_bytes,
        ct_pq_len=len(ct_pq),
        ct_cl_len=len(ct_cl),
        chunk_count=chunk_idx,
        plaintext_len=plaintext_len,
        sig_pq_len=len(sig_pq),
        sig_cl_len=len(sig_cl),
        total_bytes=total_bytes,
        header_hash=header_hash,
        body_digest=body_digest,
        policy_decision=policy_decision,
    )


def open_stream(
    in_path: str | Path,
    out_path: str | Path,
    *,
    recipient: EncryptionKeyPair,
    sender: SigningPublicKey,
    expected_context: bytes | str | None = None,
    policy: PeerPolicy | None = None,
    archive_read: bool = False,
    now_utc: int | None = None,
    max_clock_skew: int = 300,
) -> StreamEnvelopeInfo:
    """Verify policy, expiry, and signatures, then stream-decrypt `in_path` atomically to `out_path`.

    Fail-closed: `policy` is REQUIRED (`None` raises
    PolicyViolationError before any parsing, crypto, or plaintext output) and
    key roles are strictly validated (KeyValidationError) at this boundary.
    """
    # Fail closed when no policy is supplied — before parsing, crypto, or output.
    if policy is None:
        raise PolicyViolationError(
            "open_stream requires an explicit PeerPolicy; policy=None is refused "
            "(fail-closed). Pass PeerPolicy.default(policy_id=...) "
            "for ordinary local use."
        )
    # Strict key-role validation at the open boundary.
    _validate_key_role(recipient, EncryptionKeyPair, func="open_stream", role="recipient")
    _validate_key_role(sender, SigningPublicKey, func="open_stream", role="sender")
    if max_clock_skew < 0:
        raise ValueError("max_clock_skew must be >= 0")

    in_p = Path(in_path)
    out_p = Path(out_path)
    now = int(time.time()) if now_utc is None else int(now_utc)

    # Shared temp writer; nothing is created on disk until `writer.open()`.
    writer = _stream_writer(out_p, restrict_acl=True)
    with writer:
        with in_p.open("rb") as f:
            # 1. Strict header parsing
            header = _parse_stream_header(f)
            suite = header.suite

            # 2. Policy, identity, context, and expiry enforcement BEFORE scanning/crypto
            decision: PolicyDecision = policy.check_open(
                int(suite.suite_id),
                header.sender_id.hex(),
                header.recipient_id.hex(),
                header.context,
                archive_read=archive_read,
            )

            # Keys must carry exactly the registry suite parsed from the wire.
            _require_suite_match(suite, "stream", recipient=recipient, sender=sender)
            if header.sender_id != sender.key_id:
                raise AuthenticationError("Stream sender_id does not match expected sender public key")
            if header.recipient_id != recipient.key_id:
                raise AuthenticationError("Stream recipient_id does not match recipient private key")
            if expected_context is not None:
                exp_bytes = context_to_bytes(expected_context, "expected_context", MAX_CONTEXT_BYTES)
                if header.context != exp_bytes:
                    raise PolicyViolationError(
                        f"Stream context {header.context!r} does not match expected {exp_bytes!r}"
                    )

            if not archive_read:
                if header.issued_at > now + max_clock_skew:
                    raise AdmissionError(
                        f"Stream issued_at ({header.issued_at}) is in the future (now={now})"
                    )
                if header.expires_at != 0 and now > header.expires_at + max_clock_skew:
                    raise AdmissionError(
                        f"Stream envelope expired at {header.expires_at} (now={now})"
                    )

            # 3. Scan chunk framing, trailing bytes, and compute body_digest
            scanned = _scan_stream_after_header(f, header)

            # 4. Verify BOTH signatures (ML-DSA + classical if hybrid) BEFORE decapsulation
            try:
                sender.pq_object().verify(
                    scanned.sig_pq,
                    scanned.body_digest,
                    context=_stream_sig_context(suite),
                )
            except InvalidSignature as exc:
                raise AuthenticationError(f"{suite.pq_sig} stream signature verification failed") from exc
            verify_classical_message(
                sender,
                scanned.sig_cl,
                _stream_sig_message(suite, scanned.body_digest),
            )

            # 5. Decapsulate KEM(s) & derive AEAD key + base nonce
            ss_pq = recipient.pq_object().decapsulate(header.ct_pq)
            ss_cl = decapsulate_classical(recipient, header.ct_cl)
            aead_key, base_nonce = derive_aead_key_and_nonce(
                suite=suite,
                ss_pq=ss_pq,
                ss_cl=ss_cl,
                pk_pq=recipient.public.pk_pq,
                ct_pq=header.ct_pq,
                pk_cl=recipient.public.pk_cl,
                ct_cl=header.ct_cl,
                sender_id=header.sender_id,
                recipient_id=header.recipient_id,
                header_hash=header.header_hash,
            )
            aead = make_aead(suite, aead_key)

            # 6. Stream-decrypt chunks ONLY into a private sibling temp file:
            #    O_EXCL create, restrictive ACL on the EMPTY file before the
            #    first plaintext byte, cleanup on any exit.
            writer.open()

            f.seek(header.chunks_offset)
            verify_hasher = hashlib.sha3_256()
            verify_hasher.update(header.header_bytes)
            verify_hasher.update(struct.pack(">I", scanned.chunk_count))

            for idx in range(scanned.chunk_count):
                chunk_hdr = _read_exact(f, 9, "chunk header")
                c_idx, is_final, ct_chunk_len = struct.unpack(">IBI", chunk_hdr)
                expected_final = 1 if idx == scanned.chunk_count - 1 else 0
                if c_idx != idx or is_final != expected_final:
                    raise EnvelopeFormatError("Chunk framing changed during decryption")
                if ct_chunk_len < AEAD_TAG_LEN or ct_chunk_len > header.chunk_size + AEAD_TAG_LEN:
                    raise EnvelopeFormatError("Chunk length invalid during decryption")

                ct_chunk = _read_exact(f, ct_chunk_len, "chunk ciphertext")
                verify_hasher.update(chunk_hdr)
                verify_hasher.update(ct_chunk)

                chunk_nonce = _chunk_nonce(base_nonce, c_idx, is_final)
                aad = _chunk_aad(header.header_hash, c_idx, is_final)
                try:
                    pt_chunk = aead.decrypt(chunk_nonce, ct_chunk, aad)
                except InvalidTag as exc:
                    raise DecryptionError(
                        f"AEAD authentication failed on stream chunk {c_idx}"
                    ) from exc

                # No extra bytearray copy "for wiping"; `pt_chunk` is an
                # immutable bytes object that Python cannot zeroize anyway.
                writer.write(pt_chunk)

            if verify_hasher.digest() != scanned.body_digest:
                raise DecryptionError("Stream body digest changed during decryption")

        # Input file is now closed; fsync + atomically publish the authenticated plaintext.
        writer.commit()
    return _info_from_scanned(scanned, policy_decision=decision)
