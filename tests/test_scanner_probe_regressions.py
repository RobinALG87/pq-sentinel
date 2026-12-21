# SPDX-License-Identifier: Apache-2.0
"""Regression tests for posture.py and tls_probe.py.

Each test asserts the SECURE property of the scanner or the TLS probe.

Scope rules honored:
- synthetic files, certificates and keys only, created under pytest tmp_path;
- TLS only against loopback listeners started by the test itself, or with the
  connect functions mocked; name resolution is always stubbed (no real DNS);
- timing assertions use generous bounds so they are not flaky on a loaded host.
"""

from __future__ import annotations

import datetime
import importlib.util
import json
import math
import os
import random
import re
import socket
import ssl
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from hypothesis import given, settings
from hypothesis import strategies as st

import pqenv.tls_probe as tp
from pqenv import posture
from pqenv.keys import KEY_FORMAT_VERSION
from pqenv.posture import PostureReport, export_cyclonedx_cbom, scan_path
from pqenv.tls_probe import probe_tls_endpoint

SCAN_CAP_S = 5.0
_FIXED_NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
_FIXED_NOT_AFTER = datetime.datetime(2036, 1, 1, tzinfo=datetime.UTC)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _ids(report: PostureReport) -> list[str]:
    return [f.finding_id for f in report.findings]


def _scan_text(tmp_path: Path, name: str, text: str) -> PostureReport:
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    return scan_path(p)


def _deterministic_ed25519_cert_der() -> bytes:
    """Fully deterministic DER certificate (Ed25519 signatures are deterministic)."""
    key = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "poison.example"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Synthetic Test Org"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "SE"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x1234567)
        .not_valid_before(_FIXED_NOT_BEFORE)
        .not_valid_after(_FIXED_NOT_AFTER)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("poison.example")]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False
        )
        .sign(key, None)
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _mutations(der: bytes, seed: int, count: int) -> Iterator[bytes]:
    rng = random.Random(seed)
    for _ in range(count):
        buf = bytearray(der)
        for _ in range(rng.randint(1, 4)):
            buf[rng.randrange(len(buf))] = rng.randrange(256)
        yield bytes(buf)


def _lazy_field_poison(der: bytes) -> bool:
    """True if the DER loads but a lazily parsed field the scanner reads raises."""
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:
        return False
    try:
        cert.subject.rfc4514_string()
        cert.issuer.rfc4514_string()
        cert.not_valid_before_utc.isoformat()
        cert.not_valid_after_utc.isoformat()
    except Exception:
        return True
    return False


def _find_poison_cert() -> bytes:
    der = _deterministic_ed25519_cert_der()
    for candidate in _mutations(der, seed=20261221, count=20_000):
        if _lazy_field_poison(candidate):
            return candidate
    raise AssertionError("no lazily-failing certificate mutation found (test setup)")


def _dup_extension_der() -> bytes:
    """Certificate whose AKI OID is rewritten to the SKI OID: two SKI extensions,
    so accessing cert.extensions raises cryptography's DuplicateExtension."""
    der = _deterministic_ed25519_cert_der()
    needle = bytes.fromhex("0603551d23")  # 2.5.29.35 authorityKeyIdentifier
    assert der.count(needle) == 1
    return der.replace(needle, bytes.fromhex("0603551d0e"))  # 2.5.29.14 subjectKeyIdentifier


def _pem_cert(der: bytes) -> bytes:
    import base64

    b64 = base64.b64encode(der)
    body = b"\n".join(b64[i : i + 64] for i in range(0, len(b64), 64))
    return b"-----BEGIN CERTIFICATE-----\n" + body + b"\n-----END CERTIFICATE-----\n"


def _self_signed(key: Any, cn: str = "localhost") -> tuple[bytes, bytes]:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


class _LoopbackTlsServer:
    """Threaded loopback TLS listener (127.0.0.1, ephemeral port, synthetic cert).

    Records the SNI names clients send and the number of accepted connections;
    can delay every handshake to exercise the probe's overall deadline.
    """

    def __init__(
        self,
        cert_pem: bytes,
        key_pem: bytes,
        *,
        min_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2,
        max_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
        ciphers: str | None = None,
        pre_handshake_delay: float = 0.0,
    ) -> None:
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = min_version
        self._ctx.maximum_version = max_version
        if ciphers is not None:
            self._ctx.set_ciphers(ciphers)
        self._ctx.sni_callback = self._on_sni
        self._cert_pem = cert_pem
        self._key_pem = key_pem
        self._delay = pre_handshake_delay
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.sni_names: list[str | None] = []
        self.connections = 0
        self.port = 0
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._tmp: tempfile.TemporaryDirectory[str] | None = None

    def _on_sni(self, _sslobj: Any, server_name: str | None, _ctx: Any) -> None:
        with self._lock:
            self.sni_names.append(server_name)

    def __enter__(self) -> _LoopbackTlsServer:
        self._tmp = tempfile.TemporaryDirectory()
        d = Path(self._tmp.name)
        (d / "cert.pem").write_bytes(self._cert_pem)
        (d / "key.pem").write_bytes(self._key_pem)
        self._ctx.load_cert_chain(str(d / "cert.pem"), str(d / "key.pem"))
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(16)
        sock.settimeout(0.1)
        self._sock = sock
        self.port = int(sock.getsockname()[1])
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (TimeoutError, OSError):
                continue
            with self._lock:
                self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            if self._delay > 0 and self._stop.wait(self._delay):
                return
            conn.settimeout(5.0)
            with self._ctx.wrap_socket(conn, server_side=True) as ssock:
                ssock.recv(16)
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
        if self._sock is not None:
            self._sock.close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        if self._tmp is not None:
            self._tmp.cleanup()


_RealGetaddrinfo = Callable[..., list[Any]]


def _stub_resolver(
    monkeypatch: pytest.MonkeyPatch, answers: dict[str, list[list[str]]]
) -> dict[str, int]:
    """Stub socket.getaddrinfo: names in `answers` get scripted IPv4 answers
    (one list per call, the last one repeats); IP literals use the real
    function (numeric, no DNS); any other name raises. Returns call counts."""
    real: _RealGetaddrinfo = socket.getaddrinfo
    calls: dict[str, int] = {}
    lock = threading.Lock()

    def fake(host: Any, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        name = str(host)
        if name in answers:
            with lock:
                n = calls.get(name, 0)
                calls[name] = n + 1
            script = answers[name]
            ips = script[min(n, len(script) - 1)]
            p = int(port) if port is not None else 0
            return [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, p)) for ip in ips
            ]
        try:
            import ipaddress

            ipaddress.ip_address(name.split("%", 1)[0])
        except ValueError as exc:
            raise socket.gaierror(f"stub resolver: unknown synthetic name {name!r}") from exc
        return real(host, port, *args, **kwargs)

    monkeypatch.setattr("socket.getaddrinfo", fake)
    return calls


@contextmanager
def _patched(obj: Any, name: str, value: Any) -> Iterator[None]:
    """Scoped attribute patch (narrower than a whole-test monkeypatch)."""
    original = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, original)


# Reference oracle: the pre-fix YAML null-value regex (quadratic on long lines,
# harmless on the <=30-char inputs used by the property test below).
_OLD_YAML_NULL_RE = re.compile(r"^(\s*(?:-\s+)?[^:\n]+?:\s*)(?:null|~)\s*$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# YAML null cleaner / protocol canonicaliser must be linear
# ---------------------------------------------------------------------------


def test_yaml_null_cleaner_linear_time() -> None:
    """Before the fix: 1.09 s / 4.15 s / 19.7 s / 73.5 s at 8/16/32/64 KB (quadratic).
    Assert a generous absolute cap per size (fails fast at 8 KB pre-fix) and
    roughly linear growth (8x data may not cost more than 16x time + slack)."""
    timings: dict[int, float] = {}
    for kib in (8, 16, 32, 64):
        line = " " * (kib * 1024) + "x"
        t0 = time.perf_counter()
        posture._clean_yaml_null_values(line)
        elapsed = time.perf_counter() - t0
        timings[kib] = elapsed
        assert elapsed < 0.5, f"_clean_yaml_null_values on {kib} KiB took {elapsed:.3f}s"
    assert timings[64] < 16.0 * timings[8] + 0.05, f"non-linear growth: {timings}"


def test_yaml_scan_of_long_blank_line_bounded(tmp_path: Path) -> None:
    """Scan-level: a 64 KiB single-line .yaml of spaces scans fast (before the fix ~74 s)."""
    t_unit0 = time.perf_counter()
    posture._clean_yaml_null_values(" " * 8192 + "x")
    assert time.perf_counter() - t_unit0 < 0.5, "quadratic helper still present (skip slow scan)"
    p = tmp_path / "blank.yaml"
    p.write_bytes(b" " * 65536 + b"x\n")
    t0 = time.perf_counter()
    report = scan_path(p)
    elapsed = time.perf_counter() - t0
    assert report.scanned_files == 1
    assert elapsed < SCAN_CAP_S, f"64 KiB yaml line took {elapsed:.2f}s"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("owner: null", "owner: "),
        ("  - name: ~", "  - name: "),
        ("key:null", "key:"),
        ("x: NULL  ", "x: "),
        ("a: nullx", "a: nullx"),
        (": null", ": null"),
        ("no colon null", "no colon null"),
        ("cipher: RC4", "cipher: RC4"),
        ("a: b: null", "a: b: null"),
    ],
)
def test_yaml_null_cleaner_semantics(line: str, expected: str) -> None:
    assert posture._clean_yaml_null_values(line) == expected


@settings(max_examples=400, deadline=None)
@given(st.text(alphabet=" :-~nulNUL\tax#", max_size=30))
def test_yaml_null_cleaner_matches_old_regex_on_short_inputs(line: str) -> None:
    """The linear rewrite is behaviour-identical to the old regex (short inputs)."""
    assert posture._clean_yaml_null_values(line) == _OLD_YAML_NULL_RE.sub(r"\1", line)


def test_protocol_canonicaliser_linear() -> None:
    """Latent quadratic _PROTOCOL_PARTS_RE (before the fix 66 s at 64 KB): bounded now."""
    t0 = time.perf_counter()
    assert posture._canon_protocol("tls" + " " * 16384 + "x") is None
    assert time.perf_counter() - t0 < 0.5
    assert posture._canon_protocol("TLSv1.2") == "TLSV1.2"
    assert posture._canon_protocol("SSL 3.0") == "SSLV3"
    assert posture._canon_protocol("tls1") == "TLSV1.0"


# ---------------------------------------------------------------------------
# One malformed certificate/key must never abort scan_path
# ---------------------------------------------------------------------------


def test_poison_cert_does_not_abort_directory_scan(tmp_path: Path) -> None:
    """Before the fix: ValueError from issuer.rfc4514_string escaped scan_path and
    the weak nginx.conf findings in the same directory were lost."""
    poison = _find_poison_cert()
    (tmp_path / "poison.crt").write_bytes(poison)
    (tmp_path / "poison_pem.pem").write_bytes(_pem_cert(poison))
    (tmp_path / "nginx.conf").write_bytes(b"ssl_ciphers RC4-SHA;\nssl_protocols SSLv3;\n")
    report = scan_path(tmp_path)  # must not raise
    ids = _ids(report)
    assert "CFG-WEAK-CIPHER" in ids and "CFG-DEPRECATED-TLS" in ids
    contained = {"X509-UNPARSEABLE", "PEM-BLOCK-UNPARSEABLE", "SCAN-FILE-ERROR"}
    poison_findings = [f for f in report.findings if "poison" in f.file_path]
    assert len([f for f in poison_findings if f.finding_id in contained]) >= 2, ids
    assert report.scanned_files == 3
    json.loads(report.to_json())


def test_certificate_mutation_fuzz_contained() -> None:
    """Seeded mutation fuzz (before the fix: ~6% of mutations escaped as
    ValueError/KeyError/TypeError). No exception may escape the PEM/DER path."""
    der = _deterministic_ed25519_cert_der()
    for i, mutated in enumerate(_mutations(der, seed=4242, count=600)):
        for raw in (mutated, _pem_cert(mutated)):
            findings: list[posture.PostureFinding] = []
            assets: list[posture.CryptoAsset] = []
            try:
                posture._scan_pem_or_cert_bytes(
                    raw, profile="nsa-pp-26-4956", location=f"m{i}", findings=findings, assets=assets
                )
            except Exception as exc:  # pragma: no cover - the failure path
                raise AssertionError(f"mutation {i} escaped: {type(exc).__name__}: {exc}") from exc


def test_unknown_private_key_type_contained(tmp_path: Path) -> None:
    """A private-key block whose parse raises something other than ValueError /
    TypeError (e.g. UnsupportedAlgorithm) is contained per block."""
    from cryptography.exceptions import UnsupportedAlgorithm

    key_pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    p = tmp_path / "k.pem"
    p.write_bytes(key_pem + b"ssl_protocols SSLv3;\n")

    def boom(*_a: Any, **_k: Any) -> Any:
        raise UnsupportedAlgorithm("synthetic unsupported key type")

    with _patched(serialization, "load_pem_private_key", boom):
        report = scan_path(p)
    ids = _ids(report)
    assert "PEM-BLOCK-UNPARSEABLE" in ids or "SCAN-FILE-ERROR" in ids


# ---------------------------------------------------------------------------
# Private-key parse CPU cap with honest truncation finding
# ---------------------------------------------------------------------------


def _count_key_parses() -> tuple[list[int], Callable[..., Any]]:
    counter = [0]
    real = serialization.load_pem_private_key

    def counting(*a: Any, **k: Any) -> Any:
        counter[0] += 1
        return real(*a, **k)

    return counter, counting


def test_private_key_parse_cap(tmp_path: Path) -> None:
    """Before the fix: every RSA private-key block was fully validated (~0.2 s per
    RSA-2048, ~1.5 s per RSA-4096); 39 blocks in one 64 KB file took 7.6 s."""
    cap = getattr(posture, "MAX_PRIVATE_KEY_PARSES_PER_FILE", None)
    assert isinstance(cap, int) and 1 <= cap <= 8, "per-file private-key parse cap missing"
    key_pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    p = tmp_path / "bundle.key"
    p.write_bytes(key_pem * 20)
    counter, counting = _count_key_parses()
    t0 = time.perf_counter()
    with _patched(serialization, "load_pem_private_key", counting):
        report = scan_path(p)
    elapsed = time.perf_counter() - t0
    ids = _ids(report)
    assert counter[0] <= cap, f"{counter[0]} private-key parses exceeded cap {cap}"
    assert "SCAN-TRUNCATED-KEY-CAP" in ids
    assert "PEM-UNENCRYPTED-PRIVATE-KEY" in ids  # true positives for the parsed blocks kept
    trunc = next(f for f in report.findings if f.finding_id == "SCAN-TRUNCATED-KEY-CAP")
    assert trunc.severity == "INFO" and "UNVERIFIED" in trunc.detail
    assert elapsed < SCAN_CAP_S, f"capped private-key scan took {elapsed:.2f}s"

    # Keyword override is honoured (backward-compatible keyword-only option).
    counter2, counting2 = _count_key_parses()
    with _patched(serialization, "load_pem_private_key", counting2):
        scan_path(p, max_private_key_parses_per_file=1)
    assert counter2[0] <= 1


def test_oversized_private_key_block_not_parsed(tmp_path: Path) -> None:
    """A private-key block above the size cap is not handed to the parser."""
    big_body = ("QUFB" * 16 + "\n") * 120  # ~7.8 KB of base64 body
    block = f"-----BEGIN PRIVATE KEY-----\n{big_body}-----END PRIVATE KEY-----\n"
    p = tmp_path / "huge.key"
    p.write_text(block, encoding="ascii")
    counter, counting = _count_key_parses()
    with _patched(serialization, "load_pem_private_key", counting):
        report = scan_path(p)
    assert counter[0] == 0
    assert "SCAN-TRUNCATED-KEY-CAP" in _ids(report)


def test_encrypted_markers_still_classified_without_parse(tmp_path: Path) -> None:
    """Encrypted-marked blocks keep their classification (asset encrypted=true)."""
    key = ec.generate_private_key(ec.SECP384R1())
    enc_pkcs8 = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"synthetic-passphrase-g3"),
    )
    p = tmp_path / "enc.key"
    p.write_bytes(enc_pkcs8)
    report = scan_path(p)
    ids = _ids(report)
    assert "PEM-UNENCRYPTED-PRIVATE-KEY" not in ids
    assert any(a.extra_properties.get("encrypted") == "true" for a in report.assets)


# ---------------------------------------------------------------------------
# Walk honesty: nothing inspected, walk errors, unreadable files
# ---------------------------------------------------------------------------


def test_nothing_inspected_is_reported(tmp_path: Path) -> None:
    """Before the fix: empty dir / dir without scannable files -> score 100 and no
    finding at all. Score semantics are an owner decision (D-1) and unchanged;
    the report must now say honestly that nothing was inspected."""
    empty = tmp_path / "empty"
    empty.mkdir()
    report = scan_path(empty)
    assert report.scanned_files == 0
    nothing = [f for f in report.findings if f.finding_id == "SCAN-NOTHING-INSPECTED"]
    assert len(nothing) == 1 and nothing[0].severity == "INFO"
    assert report.readiness_score == 100  # D-1: scoring policy deliberately unchanged
    other = tmp_path / "other"
    other.mkdir()
    (other / "notes.txt").write_text("ssl_protocols SSLv3;\n", encoding="utf-8")
    assert "SCAN-NOTHING-INSPECTED" in _ids(scan_path(other))
    # Control: a directory with one scanned file does not carry the note.
    (other / "a.conf").write_text("ssl_protocols TLSv1.3;\n", encoding="utf-8")
    assert "SCAN-NOTHING-INSPECTED" not in _ids(scan_path(other))


def test_walk_error_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Before the fix: an unlistable subdirectory was skipped silently (os.walk
    without onerror). It must now surface as SCAN-WALK-ERROR."""
    (tmp_path / "ok").mkdir()
    (tmp_path / "ok" / "a.conf").write_text("ssl_protocols TLSv1.3;\n", encoding="utf-8")
    denied = tmp_path / "denied"
    denied.mkdir()
    (denied / "b.conf").write_text("ssl_protocols SSLv3;\n", encoding="utf-8")
    real_scandir = os.scandir

    def fake_scandir(path: Any = ".") -> Any:
        if Path(os.fspath(path)).name == "denied":
            raise PermissionError(13, "synthetic access denied", os.fspath(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)
    report = scan_path(tmp_path)
    walk_errors = [f for f in report.findings if f.finding_id == "SCAN-WALK-ERROR"]
    assert walk_errors and "denied" in walk_errors[0].file_path
    assert report.scanned_files == 1


def test_unreadable_file_does_not_abort(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Before the fix: PermissionError from open() escaped scan_path."""
    (tmp_path / "locked.conf").write_text("ssl_protocols SSLv3;\n", encoding="utf-8")
    (tmp_path / "fine.conf").write_text("ssl_ciphers RC4;\n", encoding="utf-8")
    real_os_open = os.open
    real_path_open = Path.open

    def deny_os_open(path: Any, flags: int, *a: Any, **k: Any) -> int:
        if Path(os.fspath(path)).name == "locked.conf":
            raise PermissionError(13, "synthetic access denied", os.fspath(path))
        return real_os_open(path, flags, *a, **k)

    def deny_path_open(self: Path, *a: Any, **k: Any) -> Any:
        if self.name == "locked.conf":
            raise PermissionError(13, "synthetic access denied", str(self))
        return real_path_open(self, *a, **k)

    monkeypatch.setattr(os, "open", deny_os_open)
    monkeypatch.setattr(Path, "open", deny_path_open)
    report = scan_path(tmp_path)
    ids = _ids(report)
    assert "CFG-WEAK-CIPHER" in ids
    assert "SCAN-SKIPPED-UNREADABLE" in ids
    assert "CFG-DEPRECATED-TLS" not in ids


class _ZeroIdentityStat:
    """lstat() result proxy reporting st_ino == st_dev == 0 (FAT/exFAT/some network FS)."""

    def __init__(self, real: os.stat_result) -> None:
        self._real = real

    def __getattr__(self, name: str) -> Any:
        if name in {"st_ino", "st_dev"}:
            return 0
        return getattr(self._real, name)


def test_zero_inode_files_not_collapsed(tmp_path: Path) -> None:
    """Before the fix: with st_ino == 0 every file shared identity (0, 0), so only
    the first file was scanned. ino 0 must mean 'no identity'."""
    root = tmp_path / "fat"
    root.mkdir()
    (root / "a.conf").write_text("ssl_protocols SSLv3;\n", encoding="utf-8")
    (root / "b.conf").write_text("ssl_ciphers RC4;\n", encoding="utf-8")
    real_lstat = os.lstat
    prefix = str(root)

    def zero_lstat(path: Any, *a: Any, **k: Any) -> Any:
        st_real = real_lstat(path, *a, **k)
        if os.fspath(path).startswith(prefix):
            return _ZeroIdentityStat(st_real)
        return st_real

    with _patched(os, "lstat", zero_lstat):
        report = scan_path(root)
    assert report.scanned_files == 2
    ids = _ids(report)
    assert "CFG-DEPRECATED-TLS" in ids and "CFG-WEAK-CIPHER" in ids


def test_unstatable_entry_labelled_honestly(tmp_path: Path) -> None:
    """Before the fix: an entry whose lstat fails was reported as a reparse point."""
    (tmp_path / "ghost.conf").write_text("ssl_protocols SSLv3;\n", encoding="utf-8")
    (tmp_path / "real.conf").write_text("ssl_protocols TLSv1.3;\n", encoding="utf-8")
    real_lstat = os.lstat

    def failing_lstat(path: Any, *a: Any, **k: Any) -> Any:
        if Path(os.fspath(path)).name == "ghost.conf":
            raise FileNotFoundError(2, "synthetic vanished entry", os.fspath(path))
        return real_lstat(path, *a, **k)

    with _patched(os, "lstat", failing_lstat):
        report = scan_path(tmp_path)
    ghost = [f for f in report.findings if "ghost.conf" in f.file_path]
    assert ghost and all(f.finding_id == "SCAN-SKIPPED-UNSTATABLE" for f in ghost), [
        f.finding_id for f in ghost
    ]
    assert report.scanned_files == 1


def test_file_swapped_after_walk_is_refused(tmp_path: Path) -> None:
    """TOCTOU mechanism: a file replaced (new identity) between the walk and the
    read is refused, so a post-check swap cannot substitute other content."""
    victim = tmp_path / "victim.conf"
    victim.write_text("ssl_protocols TLSv1.3;\n", encoding="utf-8")
    swap = tmp_path / "swap.tmp"
    swap.write_text("ssl_ciphers RC4;\n", encoding="utf-8")
    original_iter = posture._iter_target_files

    def iter_then_swap(*a: Any, **k: Any) -> Any:
        out = original_iter(*a, **k)
        os.replace(swap, victim)
        return out

    with _patched(posture, "_iter_target_files", iter_then_swap):
        report = scan_path(tmp_path)
    ids = _ids(report)
    assert "CFG-WEAK-CIPHER" not in ids, "swapped-in content was read"
    assert "SCAN-SKIPPED-CHANGED" in ids


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX-only: no FIFOs on this platform")
def test_fifo_in_scan_tree_does_not_hang(tmp_path: Path) -> None:
    """Before the fix (POSIX): open() on a FIFO named nginx.conf blocks
    forever. Non-regular files must be refused without blocking."""
    (tmp_path / "a.conf").write_text("ssl_ciphers RC4;\n", encoding="utf-8")
    os.mkfifo(tmp_path / "nginx.conf")  # type: ignore[attr-defined,unused-ignore]
    box: dict[str, PostureReport] = {}
    worker = threading.Thread(target=lambda: box.setdefault("r", scan_path(tmp_path)), daemon=True)
    worker.start()
    worker.join(timeout=10.0)
    assert "r" in box, "scan blocked on a FIFO"
    ids = _ids(box["r"])
    assert "CFG-WEAK-CIPHER" in ids and "SCAN-SKIPPED-NOT-REGULAR" in ids


# ---------------------------------------------------------------------------
# High-severity false positives
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("nginx_default.conf", "ssl_ciphers HIGH:!aNULL:!MD5;\n"),
        ("negated.conf", "ssl_ciphers ECDHE+AESGCM:!RC4:!3DES:!EXPORT:!eNULL:-DES-CBC3-SHA;\n"),
        ("devnull.conf", "access_log /dev/null;\nerror_log /dev/null crit;\n"),
        ("shell.conf", "export PATH=/usr/local/bin\nexport LANG=C\n"),
        ("hostname.conf", "server_name abcbc.example.org cbc.example.net;\n"),
        ("list_null.yaml", "items:\n  - null\n  - Null\nmeta: {name: null, other: ~}\nseq: [a, NULL]\n"),
        ("cr_comment.conf", "# old:\rssl_protocols SSLv3; ssl_ciphers RC4;\nssl_protocols TLSv1.3;\n"),
        ("nel_comment.conf", "# old:\x85ssl_protocols SSLv3; ssl_ciphers RC4;\nssl_protocols TLSv1.3;\n"),
    ],
)
def test_no_high_severity_false_positive(tmp_path: Path, name: str, text: str) -> None:
    report = _scan_text(tmp_path, name, text)
    bad = [
        (f.finding_id, f.algorithm)
        for f in report.findings
        if f.severity in {"CRITICAL", "HIGH"}
    ]
    assert not bad, f"{name}: false positives {bad}"


def test_apache_negated_protocols_not_flagged(tmp_path: Path) -> None:
    report = _scan_text(tmp_path, "apache.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n")
    assert "CFG-DEPRECATED-TLS" not in _ids(report)
    # Controls: enabled (unprefixed / '+'-prefixed) legacy protocols are still flagged.
    assert "CFG-DEPRECATED-TLS" in _ids(_scan_text(tmp_path, "a2.conf", "SSLProtocol +TLSv1\n"))
    assert "CFG-DEPRECATED-TLS" in _ids(_scan_text(tmp_path, "a3.conf", "SSLProtocol TLSv1.1\n"))


def test_weak_cipher_true_positives_kept(tmp_path: Path) -> None:
    r = _scan_text(tmp_path, "tp.conf", "ssl_ciphers HIGH:!aNULL:NULL-SHA:HMAC-MD5:DEFAULT:RC4;\n")
    algs = {f.algorithm for f in r.findings if f.finding_id == "CFG-WEAK-CIPHER"}
    assert {"NULL", "MD5", "RC4"} <= algs and "ANULL" not in algs, algs
    r2 = _scan_text(tmp_path, "tp2.yaml", "ciphers: \"NULL-SHA:RC4\"\nlist: [\"NULL\"]\n")
    algs2 = {f.algorithm for f in r2.findings if f.finding_id == "CFG-WEAK-CIPHER"}
    assert {"NULL", "RC4"} <= algs2, algs2
    r3 = _scan_text(tmp_path, "tp3.conf", "ssl_ciphers EXPORT:RC4;\n")
    assert "EXPORT" in {f.algorithm for f in r3.findings if f.finding_id == "CFG-WEAK-CIPHER"}


def test_generic_groups_directive_needs_tls_group(tmp_path: Path) -> None:
    """Before the fix: Kubernetes RBAC 'groups:' produced HIGH CFG-MISSING-PQ-TLS-GROUP."""
    k8s = "subjects:\n  - kind: Group\ngroups:\n  - system:masters\n  - developers\n"
    assert "CFG-MISSING-PQ-TLS-GROUP" not in _ids(_scan_text(tmp_path, "rbac.yaml", k8s))
    toml = 'groups = ["admins", "ops"]\n'
    assert "CFG-MISSING-PQ-TLS-GROUP" not in _ids(_scan_text(tmp_path, "g.toml", toml))
    # Controls: real TLS group lists without a PQ group are still flagged HIGH.
    tls_yaml = "tls:\n  groups:\n    - X25519\n    - P-256\n"
    assert "CFG-MISSING-PQ-TLS-GROUP" in _ids(_scan_text(tmp_path, "tls.yaml", tls_yaml))
    tls_yaml_same_indent = "groups:\n- secp384r1\n"
    assert "CFG-MISSING-PQ-TLS-GROUP" in _ids(_scan_text(tmp_path, "tls2.yaml", tls_yaml_same_indent))
    caddy = "tls {\n  curves x25519 secp256r1\n}\n"
    assert "CFG-MISSING-PQ-TLS-GROUP" in _ids(_scan_text(tmp_path, "Caddyfile", caddy))
    # TLS-specific directives stay unconditional (unchanged behaviour).
    assert "CFG-MISSING-PQ-TLS-GROUP" in _ids(_scan_text(tmp_path, "e.conf", "ssl_ecdh_curve auto;\n"))
    pq = "groups:\n  - X25519MLKEM768\n"
    ids_pq = _ids(_scan_text(tmp_path, "pq.yaml", pq))
    assert "CFG-PQ-GROUP-CONFIGURED" in ids_pq and "CFG-MISSING-PQ-TLS-GROUP" not in ids_pq


def test_cbc_substring_in_hostname_not_flagged(tmp_path: Path) -> None:
    r = _scan_text(tmp_path, "h.conf", "server_name abcbc.example.org;\nssl_protocols TLSv1.3;\n")
    assert "CFG-CBC-OR-STATIC-RSA" not in _ids(r)
    # Control: real CBC suite names (IANA / OpenSSL legacy) are still flagged.
    r2 = _scan_text(tmp_path, "c.conf", "ssl_ciphers TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA;\n")
    assert "CFG-CBC-OR-STATIC-RSA" in _ids(r2)
    r3 = _scan_text(tmp_path, "c3.conf", "ssl_ciphers HIGH:!DES-CBC3-SHA;\n")
    assert "CFG-CBC-OR-STATIC-RSA" not in _ids(r3)  # negated suite


# ---------------------------------------------------------------------------
# False negatives in comment handling / OpenSSL CBC names
# ---------------------------------------------------------------------------


def test_nginx_hash_inside_token_or_single_quotes_is_not_comment(tmp_path: Path) -> None:
    r = _scan_text(tmp_path, "q.conf", "add_header X-Test '#'; ssl_protocols TLSv1 TLSv1.1;\n")
    assert "CFG-DEPRECATED-TLS" in _ids(r)
    r2 = _scan_text(tmp_path, "h.conf", "ssl_ciphers HIGH#x; ssl_protocols SSLv3;\n")
    assert "CFG-DEPRECATED-TLS" in _ids(r2)
    r3 = _scan_text(tmp_path, "s.conf", "add_header X 'a # b'; ssl_ciphers RC4;\n")
    assert "CFG-WEAK-CIPHER" in _ids(r3)
    # Controls: real comments are still comments.
    r4 = _scan_text(tmp_path, "c.conf", "ssl_protocols TLSv1.3; # was SSLv3\n#ssl_ciphers RC4;\n")
    assert "CFG-DEPRECATED-TLS" not in _ids(r4) and "CFG-WEAK-CIPHER" not in _ids(r4)
    assert posture._strip_comment("ssl_ciphers 'RC4'; # MD5", "nginx") == "ssl_ciphers 'RC4'; "
    assert posture._strip_comment("it's; # RC4", "nginx") == "it's; "  # mid-token quote


def _local_openssl_knows(name: str) -> bool:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    except ssl.SSLError:
        return False
    return any(c["name"] == name for c in ctx.get_ciphers())


def test_openssl_style_cbc_and_static_rsa_names_flagged(tmp_path: Path) -> None:
    if not (_local_openssl_knows("ECDHE-RSA-AES128-SHA256") and _local_openssl_knows("AES128-SHA")):
        pytest.skip("local OpenSSL build does not list the legacy suite names")
    r = _scan_text(tmp_path, "o.conf", "ssl_ciphers ECDHE-RSA-AES128-SHA256;\n")
    assert "CFG-CBC-OR-STATIC-RSA" in _ids(r)
    r2 = _scan_text(tmp_path, "o2.conf", "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:AES128-GCM-SHA256;\n")
    assert "CFG-CBC-OR-STATIC-RSA" in _ids(r2)  # AES128-GCM-SHA256 is static-RSA key exchange
    r3 = _scan_text(tmp_path, "o3.conf", "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n")
    assert "CFG-CBC-OR-STATIC-RSA" not in _ids(r3)


# ---------------------------------------------------------------------------
# P3 items: bool suite_id, CBOM serial / schema
# ---------------------------------------------------------------------------


def test_bool_suite_id_not_treated_as_suite(tmp_path: Path) -> None:
    """JSON `true` is an int subclass in Python; it must not select suite 0x0001."""
    p = tmp_path / "k.json"
    p.write_text(
        json.dumps({"format": KEY_FORMAT_VERSION, "kind": "public", "role": "sign", "suite_id": True}),
        encoding="utf-8",
    )
    report = scan_path(p)
    assert [a.algorithm for a in report.assets] == ["unknown"]
    pol = tmp_path / "p.json"
    pol.write_text(
        json.dumps({"format": "pqenv-signed-policy-v2", "policy": {"allowed_suites": [True]}}),
        encoding="utf-8",
    )
    assert not [f for f in scan_path(pol).findings if f.category == "policy"]


def test_cbom_serial_is_rfc_uuid_and_deterministic(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.2;\n", encoding="utf-8")
    report = scan_path(tmp_path)
    a = export_cyclonedx_cbom(report)
    b = export_cyclonedx_cbom(report)
    assert a == b
    serial = a["serialNumber"]
    assert serial.startswith("urn:uuid:")
    u = uuid.UUID(serial[len("urn:uuid:") :])
    assert u.variant == uuid.RFC_4122 and u.version == 5
    refs = [c["bom-ref"] for c in a["components"]]
    assert len(refs) == len(set(refs))


def _cyclonedx_validator() -> Any:
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    draft7 = pytest.importorskip("referencing.jsonschema").DRAFT7

    spec = importlib.util.find_spec("cyclonedx")
    if spec is None or not spec.submodule_search_locations:
        pytest.skip("cyclonedx schema package not installed locally")
    res = Path(next(iter(spec.submodule_search_locations))) / "schema" / "_res"
    main = res / "bom-1.6.SNAPSHOT.schema.json"
    if not main.is_file():
        pytest.skip("local CycloneDX 1.6 schema not found")
    resources = []
    for fn in ("spdx.SNAPSHOT.schema.json", "jsf-0.82.SNAPSHOT.schema.json"):
        doc = json.loads((res / fn).read_text(encoding="utf-8"))
        resources.append(
            (
                f"http://cyclonedx.org/schema/{fn}",
                referencing.Resource.from_contents(doc, default_specification=draft7),
            )
        )
    registry = referencing.Registry().with_resources(resources)
    schema = json.loads(main.read_text(encoding="utf-8"))
    return jsonschema.Draft7Validator(schema, registry=registry)


def test_cbom_validates_against_local_cyclonedx_schema(tmp_path: Path) -> None:
    validator = _cyclonedx_validator()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert_pem, key_pem = _self_signed(key, "cbom.example")
    (tmp_path / "c.pem").write_bytes(cert_pem + key_pem)
    (tmp_path / "nginx.conf").write_text(
        "ssl_protocols TLSv1.2 TLSv1.3;\nssl_conf_command Groups X25519MLKEM768;\n", encoding="utf-8"
    )
    (tmp_path / "poison.crt").write_bytes(_find_poison_cert())
    cbom = export_cyclonedx_cbom(scan_path(tmp_path))
    errors = sorted(validator.iter_errors(cbom), key=lambda e: list(e.path))
    assert not errors, [e.message for e in errors[:5]]


# ---------------------------------------------------------------------------
# TLS probe: deny-by-default target policy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        "100.64.0.1",  # CGNAT (RFC 6598)
        "100.127.255.254",
        "224.0.0.1",  # multicast
        "239.255.255.250",
        "ff02::1",  # IPv6 multicast
        "fec0::1",  # deprecated site-local
        "::ffff:127.0.0.1",  # IPv4-mapped loopback
        "::ffff:100.64.0.1",  # IPv4-mapped CGNAT
        "fe80::1%1",  # link-local with zone id
        "64:ff9b::7f00:1",
        "2001:db8::1",  # documentation
        "198.18.0.1",  # benchmarking
        "240.0.0.1",  # reserved
        "255.255.255.255",
    ],
)
def test_non_global_targets_rejected_without_connect(
    host: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts: list[Any] = []

    def no_connect(*a: Any, **k: Any) -> Any:
        attempts.append(a)
        raise AssertionError("probe must not connect to a non-global target")

    monkeypatch.setattr(tp, "_connect_and_inspect", no_connect)
    monkeypatch.setattr(tp, "_check_tls12_fallback", no_connect)
    monkeypatch.setattr("socket.create_connection", no_connect)
    _stub_resolver(monkeypatch, {})
    result = probe_tls_endpoint(host, 443, timeout=0.5)
    assert attempts == []
    assert "TLS-PROBE-TARGET-REJECTED" in {f.finding_id for f in result.findings}
    assert result.pq_kex_probed is False


def test_hostname_resolving_to_cgnat_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_resolver(monkeypatch, {"cgnat.test": [["100.64.0.7"]]})

    def no_connect(*a: Any, **k: Any) -> Any:
        raise AssertionError("must not connect to a CGNAT address")

    monkeypatch.setattr(tp, "_connect_and_inspect", no_connect)
    result = probe_tls_endpoint("cgnat.test", 443, timeout=0.5)
    assert "TLS-PROBE-TARGET-REJECTED" in {f.finding_id for f in result.findings}


def test_classify_ip_public_controls() -> None:
    import ipaddress

    for public in ("1.1.1.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"):
        assert tp._classify_ip(ipaddress.ip_address(public)) == "public", public


# ---------------------------------------------------------------------------
# TLS probe: resolve once, pin the IP for every stage, SNI = hostname
# ---------------------------------------------------------------------------


def test_dns_rebinding_pinned_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    """Before the fix: the probe resolved for the policy check and then let
    create_connection resolve AGAIN; a rebinding resolver could redirect the
    connect. Now: one resolution, every stage connects to the pinned IP, and
    the hostname is still sent as SNI."""
    cert_pem, key_pem = _self_signed(ec.generate_private_key(ec.SECP384R1()), "rebind.test")
    with _LoopbackTlsServer(
        cert_pem, key_pem, min_version=ssl.TLSVersion.TLSv1_3, max_version=ssl.TLSVersion.TLSv1_3
    ) as srv:
        calls = _stub_resolver(monkeypatch, {"rebind.test": [["127.0.0.1"], ["127.0.0.2"]]})
        result = probe_tls_endpoint("rebind.test", srv.port, timeout=3.0, allow_private=True)
    assert calls.get("rebind.test") == 1, f"resolver called {calls} times (rebinding window)"
    assert result.probe_error is None, result.probe_error
    assert result.negotiated_version == "TLSv1.3"
    assert result.tls12_fallback_accepted is False
    assert srv.sni_names and set(srv.sni_names) == {"rebind.test"}, srv.sni_names
    assert srv.connections == 3  # verified attempt, unverified retry, TLS 1.2 fallback probe


def test_public_answer_pinned_for_all_stages(monkeypatch: pytest.MonkeyPatch) -> None:
    """Policy-level pinning: a name whose first answer is public and whose later
    answers are private never reaches the private address (connects mocked)."""
    _stub_resolver(monkeypatch, {"pin.test": [["1.1.1.1"], ["10.0.0.1"]]})
    seen: list[tuple[str, str]] = []

    def fake_connect(host: str, port: int, *, server_hostname: str, timeout: float, context: Any) -> Any:
        seen.append((host, server_hostname))
        return ("TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), None)

    def fake_fallback(host: str, port: int, *, server_hostname: str, timeout: float) -> bool:
        seen.append((host, server_hostname))
        return False

    def no_network(*a: Any, **k: Any) -> Any:
        raise AssertionError("no real connection allowed in this test")

    monkeypatch.setattr(tp, "_connect_and_inspect", fake_connect)
    monkeypatch.setattr(tp, "_check_tls12_fallback", fake_fallback)
    monkeypatch.setattr("socket.create_connection", no_network)
    result = probe_tls_endpoint("pin.test", 443, timeout=1.0)
    assert result.negotiated_version == "TLSv1.3"
    assert seen and all(h == "1.1.1.1" and sni == "pin.test" for h, sni in seen), seen


# ---------------------------------------------------------------------------
# TLS probe: overall deadline across all stages (+ bounded resolution)
# ---------------------------------------------------------------------------


def test_overall_deadline_across_stages() -> None:
    """Before the fix: timeout applied per stage; with a 0.9 s handshake delay and
    timeout=1.0 the probe took ~2.7 s over three connections."""
    cert_pem, key_pem = _self_signed(ec.generate_private_key(ec.SECP384R1()))
    timeout = 1.0
    with _LoopbackTlsServer(cert_pem, key_pem, pre_handshake_delay=0.9) as srv:
        t0 = time.perf_counter()
        result = probe_tls_endpoint("127.0.0.1", srv.port, timeout=timeout, allow_private=True)
        elapsed = time.perf_counter() - t0
    assert elapsed < timeout * 1.6 + 0.2, f"probe exceeded overall deadline: {elapsed:.2f}s"
    assert isinstance(result, tp.TlsProbeResult)
    assert "key_share" in result.epistemic_note and result.pq_kex_probed is False


def test_slow_resolution_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    """Before the fix: getaddrinfo had no bound; a 3 s resolver stall blocked 3 s."""
    release = threading.Event()

    def slow_resolver(*a: Any, **k: Any) -> list[Any]:
        release.wait(3.0)
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443))]

    monkeypatch.setattr("socket.getaddrinfo", slow_resolver)
    t0 = time.perf_counter()
    try:
        result = probe_tls_endpoint("slow.test", 443, timeout=0.5)
    finally:
        release.set()
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.5, f"resolution not bounded by the deadline: {elapsed:.2f}s"
    assert result.probe_error is not None and "deadline" in result.probe_error


def test_budget_exhausted_before_fallback_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    def slow_connect(host: str, port: int, *, server_hostname: str, timeout: float, context: Any) -> Any:
        time.sleep(min(timeout, 0.6) + 0.05)
        return ("TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), None)

    fallback_calls: list[float] = []

    def fallback(host: str, port: int, *, server_hostname: str, timeout: float) -> bool:
        fallback_calls.append(timeout)
        return False

    monkeypatch.setattr(tp, "_connect_and_inspect", slow_connect)
    monkeypatch.setattr(tp, "_check_tls12_fallback", fallback)
    result = probe_tls_endpoint("127.0.0.1", 443, timeout=0.5, allow_private=True)
    assert result.tls12_fallback_accepted is None
    assert "TLS-PROBE-BUDGET-EXHAUSTED" in {f.finding_id for f in result.findings}
    assert all(t > 0 for t in fallback_calls)


# ---------------------------------------------------------------------------
# TLS probe: certificate parse containment
# ---------------------------------------------------------------------------


def test_duplicate_extension_cert_contained(monkeypatch: pytest.MonkeyPatch) -> None:
    """Before the fix: cryptography DuplicateExtension (not a ValueError) escaped."""
    der = _dup_extension_der()
    monkeypatch.setattr(
        tp,
        "_connect_and_inspect",
        lambda *a, **k: ("TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), der),
    )
    monkeypatch.setattr(tp, "_check_tls12_fallback", lambda *a, **k: False)
    result = probe_tls_endpoint("127.0.0.1", 443, timeout=1.0, allow_private=True)
    ids = {f.finding_id for f in result.findings}
    assert "TLS-CERT-UNPARSEABLE" in ids
    assert result.leaf_cert is None and result.negotiated_version == "TLSv1.3"
    json.loads(result.to_json())


def test_leaf_certificate_mutation_fuzz_contained(monkeypatch: pytest.MonkeyPatch) -> None:
    der = _deterministic_ed25519_cert_der()
    box: dict[str, bytes] = {}
    monkeypatch.setattr(
        tp,
        "_connect_and_inspect",
        lambda *a, **k: ("TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), box["der"]),
    )
    monkeypatch.setattr(tp, "_check_tls12_fallback", lambda *a, **k: False)
    monkeypatch.setattr(ssl, "create_default_context", lambda *a, **k: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    for i, mutated in enumerate(_mutations(der, seed=777, count=250)):
        box["der"] = mutated
        try:
            result = probe_tls_endpoint("127.0.0.1", 443, timeout=1.0, allow_private=True)
        except Exception as exc:  # pragma: no cover - the failure path
            raise AssertionError(f"mutation {i} escaped: {type(exc).__name__}: {exc}") from exc
        assert result.pq_kex_probed is False


# ---------------------------------------------------------------------------
# TLS probe: argument validation, cipher classification, honest reporting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("port", "timeout"),
    [(0, 1.0), (70000, 1.0), (-1, 1.0), (443, -1.0), (443, 0.0), (443, math.nan), (443, math.inf)],
)
def test_invalid_port_or_timeout_rejected(
    port: int, timeout: float, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_connect(*a: Any, **k: Any) -> Any:
        raise AssertionError("must not connect with invalid arguments")

    monkeypatch.setattr(tp, "_connect_and_inspect", no_connect)
    monkeypatch.setattr(tp, "_check_tls12_fallback", no_connect)
    with pytest.raises(ValueError):
        probe_tls_endpoint("127.0.0.1", port, timeout=timeout, allow_private=True)


def test_bool_port_rejected() -> None:
    with pytest.raises(ValueError):
        probe_tls_endpoint("127.0.0.1", True, timeout=1.0, allow_private=True)


def test_negotiated_cipher_classification() -> None:
    classify = tp._classify_negotiated_cipher
    assert classify("TLS_AES_256_GCM_SHA384") is None
    assert classify("ECDHE-RSA-AES256-GCM-SHA384") is None
    assert classify("ECDHE-RSA-CHACHA20-POLY1305") is None
    assert classify("TLS_RSA_WITH_AES_128_CBC_SHA") == "cbc-or-static-rsa"
    assert classify("RC4-SHA") == "weak"
    if _local_openssl_knows("ECDHE-RSA-AES128-SHA256"):
        assert classify("ECDHE-RSA-AES128-SHA256") == "cbc-or-static-rsa"
    if _local_openssl_knows("AES128-GCM-SHA256"):
        assert classify("AES128-GCM-SHA256") == "cbc-or-static-rsa"  # static RSA kx


def test_loopback_tls12_cbc_suite_flagged() -> None:
    """Before the fix: ECDHE-ECDSA-AES128-SHA256 (CBC) was negotiated with no
    CBC finding because OpenSSL names do not contain 'CBC'."""
    suite = "ECDHE-ECDSA-AES128-SHA256"
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not any(c["name"] == suite for c in client.get_ciphers()):
        pytest.skip("local OpenSSL client default list lacks the CBC suite")
    cert_pem, key_pem = _self_signed(ec.generate_private_key(ec.SECP256R1()))
    with _LoopbackTlsServer(
        cert_pem,
        key_pem,
        min_version=ssl.TLSVersion.TLSv1_2,
        max_version=ssl.TLSVersion.TLSv1_2,
        ciphers=suite,
    ) as srv:
        result = probe_tls_endpoint("127.0.0.1", srv.port, timeout=3.0, allow_private=True)
    assert result.cipher_name == suite, result.probe_error
    ids = {f.finding_id for f in result.findings}
    assert "TLS-CBC-OR-STATIC-RSA" in ids
    assert "TLS-12-FALLBACK-ACCEPTED" in ids
    fb = next(f for f in result.findings if f.finding_id == "TLS-12-FALLBACK-ACCEPTED")
    assert "8446" in fb.detail  # honest wording: TLS 1.3 downgrade protection acknowledged


def test_epistemic_note_states_limits_honestly() -> None:
    result = probe_tls_endpoint("10.0.0.1", 443, timeout=0.5)
    note = result.epistemic_note
    assert "pq_kex_probed=False" in note and "key_share" in note
    assert "TLS 1.2" in note and "TLS 1.0/1.1" in note  # client minimum disclosed
    assert "deadline" in note and "resolution" in note
    assert result.pq_kex_probed is False and "UNVERIFIED" in result.pq_kex_status
