# SPDX-License-Identifier: Apache-2.0
"""Regression tests for posture.py (scanner) and tls_probe.py (TLS probe).

All tests assert the SECURE property, including quote-tracking differentials in
TOML/YAML comment stripping, `.pqk` vaults with whitespace before a BOM, bounded
per-distinct-token weak-cipher findings, and linear-time behavior. Scope rules:
- loopback listeners (127.0.0.1, ephemeral ports) and mocks only; no external or
  real internal targets are ever contacted;
- synthetic files/certs/keys only, created under pytest tmp_path;
- small adversarial inputs with generous (non-flaky) absolute time caps; no huge
  unsafe inputs;
- Windows junction regression tests run where supported; privilege-limited
  symlink cases are skipped via pytest.skip.
"""

from __future__ import annotations

import datetime
import json
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from pqenv import posture
from pqenv.posture import PostureReport, export_cyclonedx_cbom, scan_path
from pqenv.tls_probe import probe_tls_endpoint
import pqenv.tls_probe as tp

# Generous absolute caps (seconds). Measurements before the fix on this host were
# 4.5-13.0 s for these exact inputs; the hardened scanner must be orders of
# magnitude faster. Caps are deliberately loose to avoid flaky timing assertions.
SCAN_CAP_S = 5.0


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _scan_one(tmp_path: Path, name: str, content: bytes, suffix: str) -> tuple[PostureReport, list[str]]:
    p = tmp_path / (name + suffix)
    p.write_bytes(content)
    report = scan_path(p)
    return report, [f.finding_id for f in report.findings]


def _self_signed_cert_pem(
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey, common_name: str = "localhost"
) -> tuple[bytes, bytes]:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return cert_pem, key_pem


class _EphemeralTlsServer:
    """Minimal loopback TLS listener on an ephemeral port (synthetic cert only)."""

    def __init__(self, cert_pem: bytes, key_pem: bytes, *, min_version: ssl.TLSVersion,
                 max_version: ssl.TLSVersion) -> None:
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = min_version
        self._ctx.maximum_version = max_version
        self._cert_pem = cert_pem
        self._key_pem = key_pem
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.port = 0
        self.connections = 0

    def __enter__(self) -> "_EphemeralTlsServer":
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        d = Path(self._tmp.name)
        (d / "cert.pem").write_bytes(self._cert_pem)
        (d / "key.pem").write_bytes(self._key_pem)
        self._ctx.load_cert_chain(str(d / "cert.pem"), str(d / "key.pem"))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self.port = int(self._sock.getsockname()[1])
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            self.connections += 1
            try:
                with self._ctx.wrap_socket(conn, server_side=True) as ssock:
                    ssock.recv(64)
            except (ssl.SSLError, OSError):
                pass

    def __exit__(self, *exc: object) -> None:
        self._stop = True
        if self._sock is not None:
            self._sock.close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._tmp.cleanup()


# ---------------------------------------------------------------------------
# 1. ReDoS: original small adversarial inputs, generous absolute caps
# ---------------------------------------------------------------------------


def test_redos_cbc_input_now_linear(tmp_path: Path) -> None:
    """Original audit input 'A-'*n (quadratic in CBC_OR_STATIC_RSA_RE, 16 KB -> 4.5 s
    before the fix). Secure behavior: full scan_path well under a generous cap."""
    for n in (4000, 8000, 16000):
        p = tmp_path / f"cbc_{n}.conf"
        p.write_bytes(("A-" * n).encode())
        t0 = time.perf_counter()
        report = scan_path(p)
        elapsed = time.perf_counter() - t0
        assert report.scanned_files == 1
        assert elapsed < SCAN_CAP_S, f"'A-'*{n} scan took {elapsed:.2f}s (ReDoS regression)"


def test_redos_blank_lines_input_now_linear(tmp_path: Path) -> None:
    """Original audit input ' \\n'*n (quadratic in TLS_GROUPS_LINE_RE, 8 KB -> 2.7 s
    before the fix). Secure behavior: bounded scan time."""
    for n in (2000, 4000, 8000):
        p = tmp_path / f"blank_{n}.conf"
        p.write_bytes((" \n" * n).encode())
        t0 = time.perf_counter()
        report = scan_path(p)
        elapsed = time.perf_counter() - t0
        assert report.scanned_files == 1
        assert elapsed < SCAN_CAP_S, f"blank-lines*{n} scan took {elapsed:.2f}s (ReDoS regression)"


def test_redos_pem_crlf_input_now_linear(tmp_path: Path) -> None:
    """Original audit input BEGIN+CRLF*n with no END (cubic in PEM_BLOCK_RE,
    2 KB -> 11-13 s before the fix). Secure behavior: bounded scan time."""
    for n in (500, 1000, 2000):
        p = tmp_path / f"pem_{n}.pem"
        p.write_bytes(b"-----BEGIN A-----\r\n" + ("\r\n" * n).encode())
        t0 = time.perf_counter()
        report = scan_path(p)
        elapsed = time.perf_counter() - t0
        assert report.scanned_files == 1
        assert elapsed < SCAN_CAP_S, f"PEM CRLF*{n} scan took {elapsed:.2f}s (ReDoS regression)"


def test_huge_single_line_still_bounded(tmp_path: Path) -> None:
    """8 MiB single-line .conf (audit fs-bounds control) must stay bounded."""
    p = tmp_path / "huge.conf"
    p.write_bytes(b"A" * (8 * 1024 * 1024))
    t0 = time.perf_counter()
    report = scan_path(p)
    elapsed = time.perf_counter() - t0
    assert report.scanned_files == 1
    assert elapsed < 15.0, f"8 MiB single line took {elapsed:.1f}s"


def test_per_file_line_cap_bounds_work(tmp_path: Path) -> None:
    """Bounded per-file work: a file exceeding max_lines_per_file is truncated
    with an honest SCAN-TRUNCATED-LINE-CAP finding, not scanned unboundedly."""
    p = tmp_path / "many.conf"
    p.write_bytes(b"# comment line\n" * 200 + b"ssl_protocols SSLv3;\n")
    report = scan_path(p, max_lines_per_file=10)
    ids = [f.finding_id for f in report.findings]
    assert "SCAN-TRUNCATED-LINE-CAP" in ids
    # The SSLv3 directive sits beyond the cap and is honestly not reported.
    assert "CFG-DEPRECATED-TLS" not in ids
    # ...while a directive inside the cap is still detected.
    p2 = tmp_path / "few.conf"
    p2.write_bytes(b"ssl_protocols SSLv3;\n" + b"# pad\n" * 200)
    report2 = scan_path(p2, max_lines_per_file=10)
    assert "CFG-DEPRECATED-TLS" in [f.finding_id for f in report2.findings]


# ---------------------------------------------------------------------------
# 2. False-negative fixes (original audit inputs; secure behavior asserted)
# ---------------------------------------------------------------------------


def test_fn_caddyfile_tls12_tls13_detected_as_dual_stack(tmp_path: Path) -> None:
    """Caddyfile 'tls_protocols tls1.2 tls1.3' (before the fix: findings=[])."""
    sub = tmp_path / "c1"
    sub.mkdir()
    (sub / "Caddyfile").write_bytes(b"example.com {\n\ttls internal\n\ttls_protocols tls1.2 tls1.3\n}\n")
    report = scan_path(sub)
    ids = [f.finding_id for f in report.findings]
    assert "CFG-TLS12-DUAL-STACK" in ids
    assert "CFG-TLS12-CLASSICAL" not in ids  # TLS 1.3 present: not classical-only
    assert "CFG-DEPRECATED-TLS" not in ids


def test_fn_caddyfile_deprecated_tls10_tls11_detected(tmp_path: Path) -> None:
    """Caddyfile 'tls_protocols tls1.0 tls1.1' (before the fix: findings=[])."""
    sub = tmp_path / "c2"
    sub.mkdir()
    (sub / "Caddyfile").write_bytes(b"example.com {\n\ttls_protocols tls1.0 tls1.1\n}\n")
    report = scan_path(sub)
    deprecated = [f for f in report.findings if f.finding_id == "CFG-DEPRECATED-TLS"]
    assert len(deprecated) == 2
    assert all(f.severity == "CRITICAL" for f in deprecated)


def test_fn_space_syntax_detected(tmp_path: Path) -> None:
    """'protocol TLS 1.2' / 'protocol SSL 3.0' space syntax (before the fix: findings=[])."""
    _, ids = _scan_one(tmp_path, "space", b"# generic config\nprotocol TLS 1.2\nprotocol SSL 3.0\n", ".conf")
    assert "CFG-DEPRECATED-TLS" in ids  # SSL 3.0
    assert "CFG-TLS12-CLASSICAL" in ids  # TLS 1.2 without 1.3


def test_fn_legacy_encrypted_pem_detected(tmp_path: Path) -> None:
    """Legacy PEM with Proc-Type/DEK-Info DES-EDE3-CBC (before the fix: zero findings;
    PEM-WEAK-KEY-ENCRYPTION was dead code)."""
    legacy_pem = (
        b"-----BEGIN RSA PRIVATE KEY-----\n"
        b"Proc-Type: 4,ENCRYPTED\n"
        b"DEK-Info: DES-EDE3-CBC,1234567890ABCDEF\n"
        b"\n"
        b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        b"-----END RSA PRIVATE KEY-----\n"
    )
    report, ids = _scan_one(tmp_path, "legacy_key", legacy_pem, ".pem")
    assert "PEM-WEAK-KEY-ENCRYPTION" in ids
    assert any(f.severity == "HIGH" for f in report.findings if f.finding_id == "PEM-WEAK-KEY-ENCRYPTION")


def test_fn_comment_only_pq_mention_does_not_suppress_high(tmp_path: Path) -> None:
    """'# TODO: add X25519MLKEM768 later' + real curve directive without PQ group
    (before the fix: only INFO emitted, HIGH suppressed)."""
    _, ids = _scan_one(
        tmp_path, "comment_pq",
        b"# TODO: add X25519MLKEM768 later\nssl_ecdh_curve prime256v1;\n", ".conf",
    )
    assert "CFG-MISSING-PQ-TLS-GROUP" in ids
    assert "CFG-PQ-GROUP-CONFIGURED" not in ids


# ---------------------------------------------------------------------------
# 3. False-positive fixes (original audit inputs; secure behavior asserted)
# ---------------------------------------------------------------------------


def test_fp_yaml_null_values_not_flagged(tmp_path: Path) -> None:
    """YAML 'owner: null' (before the fix: CRITICAL CFG-WEAK-CIPHER)."""
    report, ids = _scan_one(tmp_path, "app", b"service:\n  owner: null\n  backup: null\n  tilt: ~\n", ".yaml")
    assert "CFG-WEAK-CIPHER" not in ids
    assert not [f for f in report.findings if f.severity == "CRITICAL"]


def test_fp_commented_out_directives_not_flagged(tmp_path: Path) -> None:
    """'# ssl_protocols SSLv3 TLSv1;' comment (before the fix: 2x CRITICAL)."""
    report, ids = _scan_one(
        tmp_path, "nginx",
        b"# ssl_protocols SSLv3 TLSv1;  # disabled 2024-01-01\nssl_protocols TLSv1.3;\n", ".conf",
    )
    assert "CFG-DEPRECATED-TLS" not in ids
    assert not [f for f in report.findings if f.severity == "CRITICAL"]


def test_fp_comment_tokens_not_flagged(tmp_path: Path) -> None:
    """Comment mentioning MD5/CBC (before the fix: CRITICAL/HIGH)."""
    report, ids = _scan_one(
        tmp_path, "notes",
        b"# historical note: this host used MD5 checksums and CBC mode in 2019\n", ".conf",
    )
    assert not [f for f in report.findings if f.severity in {"CRITICAL", "HIGH"}]


def test_fp_dual_tls12_tls13_not_classical_only(tmp_path: Path) -> None:
    """'ssl_protocols TLSv1.2 TLSv1.3;' (before the fix: HIGH 'classical-only').
    Secure behavior: no CFG-TLS12-CLASSICAL; an honest lower-severity dual-stack
    note is emitted instead."""
    report, ids = _scan_one(tmp_path, "nginx", b"ssl_protocols TLSv1.2 TLSv1.3;\n", ".conf")
    assert "CFG-TLS12-CLASSICAL" not in ids
    dual = [f for f in report.findings if f.finding_id == "CFG-TLS12-DUAL-STACK"]
    assert len(dual) == 1
    assert dual[0].severity in {"LOW", "MEDIUM"}


def test_fp_pq_group_only_in_comment_not_configured(tmp_path: Path) -> None:
    """PQ group name only in a comment (before the fix: INFO 'configured')."""
    _, ids = _scan_one(
        tmp_path, "nginx",
        b"# eventually migrate to X25519MLKEM768\nssl_protocols TLSv1.3;\n", ".conf",
    )
    assert "CFG-PQ-GROUP-CONFIGURED" not in ids


def test_fp_quoted_hash_in_nginx_value_preserved() -> None:
    """Comment stripping must not eat '#' inside double-quoted values."""
    line = posture._strip_comment('ssl_ciphers "RC4-SHA#1"; # real comment', "nginx")
    assert "RC4-SHA#1" in line
    assert "real comment" not in line


# ---------------------------------------------------------------------------
# 4. True-positive controls (detection must not be weakened by the FP fixes)
# ---------------------------------------------------------------------------


def test_tp_real_weak_config_detected(tmp_path: Path) -> None:
    conf = (
        b"ssl_protocols SSLv3 TLSv1;\n"
        b"ssl_ciphers RC4-SHA:DES-CBC3-SHA;\n"
        b"ssl_early_data on;\n"
    )
    _, ids = _scan_one(tmp_path, "nginx", conf, ".conf")
    assert "CFG-DEPRECATED-TLS" in ids
    assert "CFG-WEAK-CIPHER" in ids
    assert "CFG-CBC-OR-STATIC-RSA" in ids
    assert "CFG-TLS-0RTT-EARLY-DATA" in ids


def test_tp_clean_tls13_config_clean(tmp_path: Path) -> None:
    conf = b"ssl_protocols TLSv1.3;\nssl_conf_command Groups X25519MLKEM768;\n"
    _, ids = _scan_one(tmp_path, "nginx", conf, ".conf")
    assert "CFG-DEPRECATED-TLS" not in ids
    assert "CFG-TLS12-CLASSICAL" not in ids
    assert "CFG-TLS12-DUAL-STACK" not in ids
    assert "CFG-WEAK-CIPHER" not in ids
    assert "CFG-PQ-GROUP-CONFIGURED" in ids


def test_tp_tls12_only_still_high_classical(tmp_path: Path) -> None:
    """TLS 1.2 WITHOUT 1.3 must keep the HIGH classical-only classification."""
    report, ids = _scan_one(tmp_path, "nginx", b"ssl_protocols TLSv1.2;\n", ".conf")
    assert "CFG-TLS12-CLASSICAL" in ids
    t12 = [f for f in report.findings if f.finding_id == "CFG-TLS12-CLASSICAL"]
    assert t12[0].severity == "HIGH"


def test_tp_weak_rsa_key_detected(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    report, _ = _scan_one(tmp_path, "weak_rsa", pem, ".pem")
    assert any(
        f.finding_id == "CRYPTO-RSA-LT2048" and f.severity == "CRITICAL" for f in report.findings
    )


def test_tp_real_legacy_encrypted_pem_key(tmp_path: Path) -> None:
    """A real TraditionalOpenSSL encrypted key (BestAvailableEncryption) must be
    detected as encrypted, not crash the scanner and not be called unencrypted."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.BestAvailableEncryption(b"synthetic-passphrase"),
    )
    report, ids = _scan_one(tmp_path, "real_enc", pem, ".pem")
    assert "PEM-UNENCRYPTED-PRIVATE-KEY" not in ids
    assert any(
        a.extra_properties.get("encrypted") == "true"
        for a in report.assets
        if a.asset_type == "related-crypto-material"
    )


def test_vault_v1_and_v2_both_detected(tmp_path: Path) -> None:
    """The keystore writes pqenv-vault-v2 while
    legacy v1 loads remain supported; the scanner must detect BOTH formats.
    v1-only detection would miss every newly sealed vault. Uses a real seal for v2 (synthetic key/passphrase)
    and a synthetic legacy-format dict for v1."""
    from pqenv.keys import generate_signing_keypair
    from pqenv.keystore import save_vault
    from pqenv.suites import SuiteId

    # Genuine pqenv-vault-v2 produced by the current keystore code.
    keypair = generate_signing_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
    v2_path = tmp_path / "alice.v2.vault.json"
    save_vault(keypair, v2_path, "synthetic-vault-passphrase-scn")
    report_v2 = scan_path(v2_path)
    ids_v2 = [f.finding_id for f in report_v2.findings]
    assert "PQENV-VAULT-ENCRYPTED" in ids_v2, f"v2 vault not detected: {ids_v2}"
    v2_finding = next(f for f in report_v2.findings if f.finding_id == "PQENV-VAULT-ENCRYPTED")
    assert "pqenv-vault-v2" in v2_finding.title
    assert v2_finding.algorithm is not None and "argon2id" in v2_finding.algorithm
    assert any(
        a.extra_properties.get("vaultFormat") == "pqenv-vault-v2" for a in report_v2.assets
    )

    # Synthetic legacy pqenv-vault-v1 dict (older format: same metadata shape).
    v1_path = tmp_path / "legacy.v1.vault.json"
    v1_path.write_text(
        json.dumps(
            {
                "format": "pqenv-vault-v1",
                "kdf": {"name": "argon2id", "memory_cost": 65536, "lanes": 4,
                        "iterations": 3, "salt": "QUJD"},
                "cipher": {"name": "AES-256-GCM", "nonce": "QUJD"},
                "suite_id": 1,
                "role": "sign",
                "key_id": "ab" * 16,
                "ciphertext": "QUJD",
            }
        ),
        encoding="utf-8",
    )
    report_v1 = scan_path(v1_path)
    ids_v1 = [f.finding_id for f in report_v1.findings]
    assert "PQENV-VAULT-ENCRYPTED" in ids_v1, f"legacy v1 vault not detected: {ids_v1}"
    v1_finding = next(f for f in report_v1.findings if f.finding_id == "PQENV-VAULT-ENCRYPTED")
    assert "pqenv-vault-v1" in v1_finding.title
    assert any(
        a.extra_properties.get("vaultFormat") == "pqenv-vault-v1" for a in report_v1.assets
    )


def test_pqk_v2_vault_detected_by_extension_and_content(tmp_path: Path) -> None:
    """`save_vault` writes `*.key.pqk`; a scanner that dispatched only `.json`
    as JSON would miss every .pqk vault. Secure behavior: .pqk files are read
    and parsed with the same strict JSON validation as .json."""
    from pqenv.keys import generate_signing_keypair
    from pqenv.keystore import save_vault
    from pqenv.suites import SuiteId

    keypair = generate_signing_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
    pqk_path = tmp_path / "alice.sign.key.pqk"  # exact keystore/CLI naming
    save_vault(keypair, pqk_path, "synthetic-vault-passphrase-scn")
    report = scan_path(pqk_path)
    ids = [f.finding_id for f in report.findings]
    assert "PQENV-VAULT-ENCRYPTED" in ids, f".pqk v2 vault missed: {ids}"
    finding = next(f for f in report.findings if f.finding_id == "PQENV-VAULT-ENCRYPTED")
    assert "pqenv-vault-v2" in finding.title
    assert finding.algorithm is not None and "argon2id" in finding.algorithm
    assert any(a.extra_properties.get("vaultFormat") == "pqenv-vault-v2" for a in report.assets)


def test_pqk_v1_legacy_vault_detected(tmp_path: Path) -> None:
    """Legacy pqenv-vault-v1 content under the .pqk extension must also be
    detected (same strict JSON dispatch as .json)."""
    pqk_path = tmp_path / "legacy.key.pqk"
    pqk_path.write_text(
        json.dumps(
            {
                "format": "pqenv-vault-v1",
                "kdf": {"name": "argon2id", "memory_cost": 65536, "lanes": 4,
                        "iterations": 3, "salt": "QUJD"},
                "cipher": {"name": "AES-256-GCM", "nonce": "QUJD"},
                "suite_id": 1,
                "role": "sign",
                "key_id": "ab" * 16,
                "ciphertext": "QUJD",
            }
        ),
        encoding="utf-8",
    )
    report = scan_path(pqk_path)
    ids = [f.finding_id for f in report.findings]
    assert "PQENV-VAULT-ENCRYPTED" in ids, f".pqk v1 vault missed: {ids}"
    finding = next(f for f in report.findings if f.finding_id == "PQENV-VAULT-ENCRYPTED")
    assert "pqenv-vault-v1" in finding.title


def test_pqk_binary_and_nonobject_content_skipped_safely(tmp_path: Path) -> None:
    """Binary safety preserved: garbage/non-object content under .pqk (and .json)
    is skipped silently — no crash, no fabricated findings. Controls: a real
    vault under .json is still detected (content gate must not break .json)."""
    garbage = tmp_path / "garbage.key.pqk"
    garbage.write_bytes(bytes(range(256)) * 2)
    report_g = scan_path(garbage)
    assert report_g.scanned_files == 1  # read and dispatched, honestly no findings
    assert report_g.findings == []

    array_json = tmp_path / "array.pqk"
    array_json.write_bytes(b'[1, 2, 3]')
    report_a = scan_path(array_json)
    assert report_a.findings == []  # top-level non-object: not parsed as key material

    not_json = tmp_path / "text.pqk"
    not_json.write_bytes(b"this is not json at all\n")
    report_t = scan_path(not_json)
    assert report_t.findings == []

    # Control: same vault content under .json still detected (gate is content-
    # aware, not extension-restrictive in the wrong direction).
    from pqenv.keys import generate_signing_keypair
    from pqenv.keystore import save_vault
    from pqenv.suites import SuiteId

    keypair = generate_signing_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
    json_path = tmp_path / "alice.vault.json"
    save_vault(keypair, json_path, "synthetic-vault-passphrase-scn")
    report_j = scan_path(json_path)
    assert "PQENV-VAULT-ENCRYPTED" in [f.finding_id for f in report_j.findings]

    # Control: leading whitespace/BOM before '{' still parses (content gate
    # must not reject valid JSON with padding).
    padded = tmp_path / "padded.pqk"
    padded.write_bytes(b"\xef\xbb\xbf \n\t " + json_path.read_bytes())
    report_p = scan_path(padded)
    assert "PQENV-VAULT-ENCRYPTED" in [f.finding_id for f in report_p.findings]


def test_signed_policy_v2_bundle_detected(tmp_path: Path) -> None:
    """The scanner must recognize pqenv-signed-policy-v2
    bundles (route-bound, policy nested under "policy") and still assess their
    allowed_suites. Same integration-regression class as the v2 vault format."""
    from pqenv.keys import generate_signing_keypair
    from pqenv.policy import PeerPolicy
    from pqenv.signed_policy import sign_policy_bundle
    from pqenv.suites import SuiteId

    suite = SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384
    alice = generate_signing_keypair(suite)
    policy = PeerPolicy.default(
        "scn-route",
        allowed_suites=(suite, SuiteId.PQONLY_MLKEM1024_MLDSA87),
    )
    bundle = sign_policy_bundle(policy, alice, route_id="scn-route", reason="scn-regression")
    p = tmp_path / "policy.signed.json"
    bundle.save(p)
    report = scan_path(p)
    # The nested policy object was parsed: its allowed_suites are assessed.
    assert any(f.finding_id == "PP26-SUITE-COMPLIANT" for f in report.findings), (
        f"signed-policy-v2 allowed_suites not assessed: {[f.finding_id for f in report.findings]}"
    )
    assert all(f.category == "policy" for f in report.findings)


# ---------------------------------------------------------------------------
# 5. Filesystem hardening: reparse points, identity dedup, confinement, CBOM
# ---------------------------------------------------------------------------


def _make_junction(link: Path, target: Path) -> bool:
    """Directory link the walk must not follow: a junction on Windows, a symlink on POSIX."""
    if sys.platform != "win32":
        link.symlink_to(target, target_is_directory=True)
        return True
    r = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True, timeout=30,
    )
    return r.returncode == 0


def _rmtree_cmd(path: Path) -> None:
    if sys.platform != "win32":
        shutil.rmtree(path)
        return
    subprocess.run(["cmd", "/c", "rmdir", "/s", "/q", str(path)],
                   capture_output=True, timeout=120)


def test_junction_loop_not_duplicated(tmp_path: Path) -> None:
    """Before the fix: 1 real file scanned 27x via junction loop, 27 duplicate
    CBOM assets. Secure behavior: junction skipped, file scanned exactly once."""
    real = tmp_path / "looptest" / "real"
    real.mkdir(parents=True)
    (real / "a.conf").write_bytes(b"ssl_protocols SSLv3;\n")
    if not _make_junction(tmp_path / "looptest" / "loop", tmp_path / "looptest"):
        pytest.skip("junction creation not supported here")
    try:
        report = scan_path(tmp_path / "looptest")
        assert report.scanned_files == 1, f"junction loop duplicated scanning: {report.scanned_files}"
        assert len([f for f in report.findings if f.finding_id == "CFG-DEPRECATED-TLS"]) == 1
        # CBOM assets deduped by resolved file identity: one physical file -> one asset
        assert len(report.assets) == 1
        cbom = export_cyclonedx_cbom(report)
        bom_refs = [c["bom-ref"] for c in cbom["components"]]
        assert len(bom_refs) == len(set(bom_refs))
        assert any(f.finding_id == "SCAN-SKIPPED-REPARSE-POINT" for f in report.findings)
    finally:
        _rmtree_cmd(tmp_path / "looptest")


def test_junction_pointing_outside_not_followed(tmp_path: Path) -> None:
    """Before the fix: recursive scan walked a junction outside scan_root
    and leaked outside file locations/cert subjects into the CBOM."""
    inside = tmp_path / "scanroot"
    outside = tmp_path / "outside"
    inside.mkdir()
    outside.mkdir()
    (inside / "in.conf").write_bytes(b"ssl_protocols TLSv1.3;\n")
    (outside / "secret.conf").write_bytes(b"ssl_protocols SSLv3;\n")
    if not _make_junction(inside / "escape", outside):
        pytest.skip("junction creation not supported here")
    try:
        report = scan_path(inside)
        scanned_paths = {f.file_path for f in report.findings}
        assert report.scanned_files == 1
        outside_str = str(outside)
        assert not any(str(p).startswith(outside_str) for p in scanned_paths), (
            f"junction escape: outside paths leaked: {scanned_paths}"
        )
        assert not any("secret.conf" in str(p) for p in scanned_paths)
        assert not any("secret.conf" in a.location for a in report.assets)
        assert any(f.finding_id == "SCAN-SKIPPED-REPARSE-POINT" for f in report.findings)
    finally:
        _rmtree_cmd(inside)


def test_symlink_skip_gap_marked(tmp_path: Path) -> None:
    """GAP marker: real symlink creation requires SeCreateSymbolicLinkPrivilege
    (WinError 1314) on this host. If creation succeeds, the walk must skip it."""
    target = tmp_path / "real.conf"
    target.write_bytes(b"ssl_protocols SSLv3;\n")
    link = tmp_path / "link.conf"
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"GAP: symlink creation not permitted on this host ({exc})")
    report = scan_path(tmp_path)
    assert report.scanned_files == 1  # only the real file, not the symlink
    assert any(f.finding_id == "SCAN-SKIPPED-REPARSE-POINT" for f in report.findings)


def test_confinement_revalidated_before_read(tmp_path: Path) -> None:
    """D7: confine_to re-validates every collected file against the resolved root
    immediately before reading; outside files are skipped with an honest finding."""
    root = tmp_path / "root"
    root.mkdir()
    inside = root / "inside"
    inside.mkdir()
    (inside / "a.conf").write_bytes(b"ssl_protocols SSLv3;\n")
    (root / "b.conf").write_bytes(b"ssl_protocols SSLv3;\n")
    report = scan_path(root, confine_to=inside)
    ids = [f.finding_id for f in report.findings]
    assert "SCAN-SKIPPED-UNCONFINED" in ids
    assert report.scanned_files == 1
    assert all("b.conf" not in f.file_path or f.finding_id == "SCAN-SKIPPED-UNCONFINED"
               for f in report.findings)


def test_default_dir_confinement_holds(tmp_path: Path) -> None:
    """Directory scans default to confinement at the resolved target directory."""
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.conf").write_bytes(b"ssl_protocols TLSv1.3;\n")
    report = scan_path(root)
    assert report.scanned_files == 1
    assert not any(f.finding_id == "SCAN-SKIPPED-UNCONFINED" for f in report.findings)


def test_hardlinked_file_scanned_once(tmp_path: Path) -> None:
    """Identity dedup: two hard links to one physical file yield one scan."""
    real = tmp_path / "real.conf"
    real.write_bytes(b"ssl_protocols SSLv3;\n")
    link = tmp_path / "link.conf"
    try:
        link.hardlink_to(real)
    except OSError as exc:
        pytest.skip(f"GAP: hardlink creation not permitted ({exc})")
    report = scan_path(tmp_path)
    assert report.scanned_files == 1
    assert len([f for f in report.findings if f.finding_id == "CFG-DEPRECATED-TLS"]) == 1


# ---------------------------------------------------------------------------
# 6. tls_probe target policy: default reject before connecting
# ---------------------------------------------------------------------------


def test_probe_default_rejects_loopback_without_connecting(tmp_path: Path) -> None:
    """Default policy must reject 127.0.0.1 BEFORE any connection attempt."""
    listened = {"count": 0}
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(5)
    lsock.settimeout(2.0)
    port = int(lsock.getsockname()[1])

    def count_connections() -> None:
        try:
            while True:
                conn, _ = lsock.accept()
                listened["count"] += 1
                conn.close()
        except (OSError, socket.timeout):
            pass

    th = threading.Thread(target=count_connections, daemon=True)
    th.start()
    try:
        result = probe_tls_endpoint("127.0.0.1", port, timeout=1.0)
        assert isinstance(result, tp.TlsProbeResult)
        assert result.probe_error is not None
        ids = {f.finding_id for f in result.findings}
        assert "TLS-PROBE-TARGET-REJECTED" in ids
        assert result.negotiated_version is None
        assert "key_share" in result.epistemic_note  # epistemic note intact
        assert "UNVERIFIED" in result.pq_kex_status
        json.loads(result.to_json())  # structured result is JSON-serializable
        th.join(timeout=2.5)
        assert listened["count"] == 0, "default policy connected to a loopback target"
    finally:
        lsock.close()


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1", "localhost", "::1", "10.0.0.5", "192.168.1.10", "172.16.0.9",
     "169.254.1.1", "fe80::1", "0.0.0.0"],
)
def test_probe_default_rejects_nonpublic_targets(host: str) -> None:
    """Loopback/private/link-local/unspecified targets rejected by default, no raise."""
    result = probe_tls_endpoint(host, 443, timeout=0.5)
    assert isinstance(result, tp.TlsProbeResult)
    assert result.probe_error is not None
    assert "TLS-PROBE-TARGET-REJECTED" in {f.finding_id for f in result.findings}


def test_probe_rejects_invalid_host_strings() -> None:
    for bad in ("http://example.com/x", "example.com/path", "exa mple.com", ""):
        result = probe_tls_endpoint(bad, 443, timeout=0.5)
        assert result.probe_error is not None
        assert "TLS-PROBE-TARGET-INVALID" in {f.finding_id for f in result.findings}


def test_probe_unresolvable_host_structured_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """DNS failure must return a structured result, not raise gaierror.
    getaddrinfo is mocked to raise: no real DNS query leaves the machine."""

    def fail_resolution(*a: object, **k: object) -> None:
        raise socket.gaierror("synthetic resolution failure")

    monkeypatch.setattr("socket.getaddrinfo", fail_resolution)
    result = probe_tls_endpoint("some-hostname.example", 443, timeout=0.5)
    assert isinstance(result, tp.TlsProbeResult)
    assert result.probe_error is not None
    assert "TLS-PROBE-ERROR" in {f.finding_id for f in result.findings}
    assert "key_share" in result.epistemic_note


# ---------------------------------------------------------------------------
# 7. tls_probe structured error containment (allow_private=True, loopback only)
# ---------------------------------------------------------------------------


def test_probe_allow_private_loopback_tls13_full_result(tmp_path: Path) -> None:
    """Explicit allow_private=True enables synthetic loopback probing; the full
    structured result with epistemic_note must be preserved."""
    key = ec.generate_private_key(ec.SECP384R1())
    cert_pem, key_pem = _self_signed_cert_pem(key)
    with _EphemeralTlsServer(cert_pem, key_pem,
                             min_version=ssl.TLSVersion.TLSv1_3,
                             max_version=ssl.TLSVersion.TLSv1_3) as srv:
        result = probe_tls_endpoint(
            "127.0.0.1", srv.port, timeout=3.0, server_hostname="localhost", allow_private=True
        )
        assert result.probe_error is None
        assert result.negotiated_version == "TLSv1.3"
        assert result.cert_verified is False  # self-signed, honestly reported
        assert result.leaf_cert is not None
        assert result.leaf_cert.public_key_type == "EC"
        assert result.pq_kex_probed is False
        assert "UNVERIFIED" in result.pq_kex_status
        assert "key_share" in result.epistemic_note
        ids = {f.finding_id for f in result.findings}
        assert "TLS-CERT-UNVERIFIED" in ids
        assert "TLS-HNDL-SINGLE-HOP-AND-0RTT-NOTE" in ids
        # TLS 1.3-only server: fallback clearly refused -> False (not None, not True)
        assert result.tls12_fallback_accepted is False
        json.loads(result.to_json())


def test_probe_non_tls_endpoint_structured_no_raise(tmp_path: Path) -> None:
    """Before the fix: non-TLS endpoint raised uncaught ssl.SSLError.
    Secure behavior: structured result, no exception escapes."""
    plain = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    plain.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    plain.bind(("127.0.0.1", 0))
    plain.listen(1)
    port = int(plain.getsockname()[1])

    def serve_once() -> None:
        try:
            conn, _ = plain.accept()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            conn.close()
        except OSError:
            pass

    th = threading.Thread(target=serve_once, daemon=True)
    th.start()
    try:
        result = probe_tls_endpoint("127.0.0.1", port, timeout=2.0, allow_private=True)
        assert isinstance(result, tp.TlsProbeResult)
        assert result.probe_error is not None
        assert "TLS-PROBE-ERROR" in {f.finding_id for f in result.findings}
        assert "key_share" in result.epistemic_note
    finally:
        plain.close()
        th.join(timeout=2.0)


def test_probe_closed_port_structured_no_raise() -> None:
    """Before the fix: connect failure raised uncaught TimeoutError/OSError."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    closed_port = int(s.getsockname()[1])
    s.close()
    result = probe_tls_endpoint("127.0.0.1", closed_port, timeout=1.0, allow_private=True)
    assert isinstance(result, tp.TlsProbeResult)
    assert result.probe_error is not None
    assert result.tls12_fallback_accepted is None
    assert "TLS-PROBE-ERROR" in {f.finding_id for f in result.findings}
    assert "key_share" in result.epistemic_note


def test_probe_silent_tarpit_bounded_and_structured() -> None:
    """Before the fix: tarpit wait was bounded but TimeoutError escaped.
    Secure behavior: bounded wait AND structured result."""
    tarpit = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tarpit.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tarpit.bind(("127.0.0.1", 0))
    tarpit.listen(4)
    port = int(tarpit.getsockname()[1])
    held: list[socket.socket] = []

    def accept_and_hold() -> None:
        try:
            while True:
                conn, _ = tarpit.accept()
                held.append(conn)
        except OSError:
            pass

    th = threading.Thread(target=accept_and_hold, daemon=True)
    th.start()
    t0 = time.perf_counter()
    try:
        result = probe_tls_endpoint("127.0.0.1", port, timeout=1.5, allow_private=True)
        elapsed = time.perf_counter() - t0
        assert elapsed < 10.0, f"tarpit probe not bounded: {elapsed:.1f}s"
        assert isinstance(result, tp.TlsProbeResult)
        assert result.probe_error is not None
        assert "key_share" in result.epistemic_note
    finally:
        tarpit.close()
        for c in held:
            c.close()
        th.join(timeout=2.0)


def test_probe_malformed_der_structured_no_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    """Before the fix: garbage DER raised uncaught ValueError from
    _parse_leaf_certificate. Secure behavior: structured result, TLS-CERT-UNPARSEABLE
    finding, epistemic_note intact."""
    monkeypatch.setattr(
        tp, "_connect_and_inspect",
        lambda *a, **k: ("TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
                         b"\x30\x82\x01\x00garbage-not-valid-der"),
    )
    monkeypatch.setattr(tp, "_check_tls12_fallback", lambda *a, **k: False)
    result = probe_tls_endpoint("127.0.0.1", 443, timeout=1.0, allow_private=True)
    assert isinstance(result, tp.TlsProbeResult)
    assert result.leaf_cert is None
    assert result.probe_error is not None
    ids = {f.finding_id for f in result.findings}
    assert "TLS-CERT-UNPARSEABLE" in ids
    assert "TLS-HNDL-SINGLE-HOP-AND-0RTT-NOTE" in ids
    assert result.negotiated_version == "TLSv1.3"  # handshake info preserved
    assert "key_share" in result.epistemic_note
    json.loads(result.to_json())


def test_probe_truncated_der_structured_no_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    monkeypatch.setattr(
        tp, "_connect_and_inspect",
        lambda *a, **k: ("TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), der[:64]),
    )
    monkeypatch.setattr(tp, "_check_tls12_fallback", lambda *a, **k: False)
    result = probe_tls_endpoint("127.0.0.1", 443, timeout=1.0, allow_private=True)
    assert result.leaf_cert is None
    assert "TLS-CERT-UNPARSEABLE" in {f.finding_id for f in result.findings}


def test_probe_unknown_spki_algorithm_contained(monkeypatch: pytest.MonkeyPatch) -> None:
    """Before the fix: unknown SPKI OID raised uncaught UnsupportedAlgorithm at
    cert.public_key(). Secure behavior: contained; cert metadata kept with honest
    public_key_type='Unknown' (or structured UNPARSEABLE result)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    der = bytearray(cert.public_bytes(serialization.Encoding.DER))
    # Rewrite the SPKI algorithm OID (1.2.840.113549.1.1.1 rsaEncryption) last byte
    # to an unknown OID arc, mirroring the original audit mock.
    oid = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])
    idx = der.find(oid)
    assert idx >= 0
    der[idx + len(oid) - 1] = 0x7F  # 1.2.840.113549.1.1.127 (unknown)
    monkeypatch.setattr(
        tp, "_connect_and_inspect",
        lambda *a, **k: ("TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), bytes(der)),
    )
    monkeypatch.setattr(tp, "_check_tls12_fallback", lambda *a, **k: False)
    result = probe_tls_endpoint("127.0.0.1", 443, timeout=1.0, allow_private=True)
    assert isinstance(result, tp.TlsProbeResult)  # no UnsupportedAlgorithm escapes
    ids = {f.finding_id for f in result.findings}
    assert "TLS-HNDL-SINGLE-HOP-AND-0RTT-NOTE" in ids
    assert "key_share" in result.epistemic_note
    if result.leaf_cert is not None:
        assert result.leaf_cert.public_key_type == "Unknown"
    else:
        assert "TLS-CERT-UNPARSEABLE" in ids


def test_probe_no_peer_cert_note_preserved(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        tp, "_connect_and_inspect",
        lambda *a, **k: ("TLSv1.3", ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), None),
    )
    monkeypatch.setattr(tp, "_check_tls12_fallback", lambda *a, **k: None)
    result = probe_tls_endpoint("127.0.0.1", 443, timeout=1.0, allow_private=True)
    assert result.leaf_cert is None
    assert result.tls12_fallback_accepted is None
    assert "key_share" in result.epistemic_note
    assert "TLS-HNDL-SINGLE-HOP-AND-0RTT-NOTE" in {f.finding_id for f in result.findings}


# ---------------------------------------------------------------------------
# 8. TLS 1.2 fallback ambiguity (ambiguous -> None, not false safety)
# ---------------------------------------------------------------------------


class _FakeSSLError(ssl.SSLError):
    """SSLError with a controlled .reason (property shadows the C-level descriptor)."""

    def __init__(self, reason: str) -> None:
        super().__init__("synthetic")
        self._reason = reason

    @property
    def reason(self) -> str:  # type: ignore[override]
        return self._reason


def test_fallback_clear_protocol_refusal_is_false(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_refusal(*a: object, **k: object) -> None:
        raise _FakeSSLError("TLSV1_ALERT_PROTOCOL_VERSION")

    monkeypatch.setattr("socket.create_connection", raise_refusal)
    assert tp._check_tls12_fallback("127.0.0.1", 443, server_hostname="x", timeout=0.5) is False


def test_fallback_ambiguous_sslerror_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    """Audit F9: ambiguous SSLError (e.g. handshake failure / cipher mismatch) must
    NOT be reported as False ('refused') — that would be false safety."""
    def raise_ambiguous(*a: object, **k: object) -> None:
        raise _FakeSSLError("SSLV3_ALERT_HANDSHAKE_FAILURE")

    monkeypatch.setattr("socket.create_connection", raise_ambiguous)
    assert tp._check_tls12_fallback("127.0.0.1", 443, server_hostname="x", timeout=0.5) is None


def test_fallback_oserror_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_timeout(*a: object, **k: object) -> None:
        raise TimeoutError("timed out")

    monkeypatch.setattr("socket.create_connection", raise_timeout)
    assert tp._check_tls12_fallback("127.0.0.1", 443, server_hostname="x", timeout=0.5) is None


def test_fallback_never_raises_on_value_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_value(*a: object, **k: object) -> None:
        raise ValueError("synthetic")

    monkeypatch.setattr("socket.create_connection", raise_value)
    assert tp._check_tls12_fallback("127.0.0.1", 443, server_hostname="x", timeout=0.5) is None

# ---------------------------------------------------------------------------
# 9. Quote tracking in comment stripping, .pqk BOM handling
# ---------------------------------------------------------------------------


def test_nginx_escaped_quote_keeps_active_token(tmp_path: Path) -> None:
    """Nginx quoted strings honor backslash escapes, so an escaped quote (a
    backslash followed by a quote) must not close the string, and the active
    RC4 token behind it must be detected. Controls: a real comment is still
    stripped and an active token is still detected. Without escape handling
    the RC4 token would be stripped as a "comment" (findings=[]).
    """
    line = 'ssl_ciphers "AES\\" # RC4";'
    stripped = posture._strip_comment(line, "nginx")
    assert "RC4" in stripped, f"active token stripped as comment: {stripped!r}"
    report, ids = _scan_one(tmp_path, "escape", (line + "\n").encode(), ".conf")
    assert "CFG-WEAK-CIPHER" in ids
    weak = [f for f in report.findings if f.finding_id == "CFG-WEAK-CIPHER"]
    assert weak[0].algorithm == "RC4"
    # Escaped quote AND a trailing real comment: RC4 stays active, comment stripped.
    line2 = 'ssl_ciphers "AES\\" # RC4"; # real note MD5'
    stripped2 = posture._strip_comment(line2, "nginx")
    assert "RC4" in stripped2
    assert "MD5" not in stripped2
    report2, ids2 = _scan_one(tmp_path, "escape2", (line2 + "\n").encode(), ".conf")
    assert "CFG-WEAK-CIPHER" in ids2
    assert not any("MD5" in json.dumps(f.to_dict()) for f in report2.findings)
    # S1b control: RC4 in a real comment stays ignored.
    _, ids_b = _scan_one(tmp_path, "plain", b'ssl_ciphers "AES"; # RC4\n', ".conf")
    assert "CFG-WEAK-CIPHER" not in ids_b
    # S1c control: active RC4 token still detected (true positive preserved).
    _, ids_c = _scan_one(tmp_path, "active", b"ssl_ciphers RC4;\n", ".conf")
    assert "CFG-WEAK-CIPHER" in ids_c


def test_toml_escaped_quote_keeps_active_token(tmp_path: Path) -> None:
    """TOML basic strings honor
    backslash escapes. Controls: a real comment after a closed basic string is
    still stripped, and TOML literal ('...') strings keep their no-escape
    semantics (a single quote always closes)."""
    line = 'ciphers = "AES\\" # RC4"'
    stripped = posture._strip_comment(line, "toml")
    assert "RC4" in stripped, f"active token stripped as comment: {stripped!r}"
    report, ids = _scan_one(tmp_path, "esc", (line + "\n").encode(), ".toml")
    assert "CFG-WEAK-CIPHER" in ids
    weak = [f for f in report.findings if f.finding_id == "CFG-WEAK-CIPHER"]
    assert weak[0].algorithm == "RC4"
    # Control: real comment after a closed basic string is still stripped.
    _, ids2 = _scan_one(tmp_path, "esc_ctl", b'ciphers = "AES" # RC4\n', ".toml")
    assert "CFG-WEAK-CIPHER" not in ids2
    # Control: TOML literal strings have no escapes — a quote closes the string.
    lit = posture._strip_comment("ciphers = 'AES' # RC4", "toml")
    assert "RC4" not in lit


def test_yaml_doubled_single_quote_keeps_active_token(tmp_path: Path) -> None:
    """YAML single-quoted scalars escape a quote by doubling it
    (two single quotes), so content after a doubled quote is active value
    content, not a comment; the tracker now implements the doubling explicitly.
    Mechanism note: on single-line inputs a toggle-on-every-quote tracker is
    already state-equivalent to doubling, so this test locks the secure
    property; a scan-level "MD5 missed" symptom on this input would come from
    a one-finding-per-file weak-cipher break. Weak-cipher findings are
    reported per distinct token (bounded), so this input surfaces BOTH RC4 and MD5 (asserted
    below); real comments remain ignored."""
    line = "cipher: 'RC4'' # MD5'"
    stripped = posture._strip_comment(line, "yaml")
    assert stripped == line  # nothing stripped: there is no real comment here
    assert "MD5" in stripped
    # A weak token appearing ONLY after a doubled quote must be detected.
    report, ids = _scan_one(tmp_path, "dup", b"cipher: 'AES'' # MD5'\n", ".yml")
    assert "CFG-WEAK-CIPHER" in ids
    weak = [f for f in report.findings if f.finding_id == "CFG-WEAK-CIPHER"]
    assert weak[0].algorithm == "MD5"
    # The same file must surface BOTH distinct weak tokens
    # (bounded per-distinct-token reporting).
    report2, ids2 = _scan_one(tmp_path, "dup_exact", b"cipher: 'RC4'' # MD5'\n", ".yml")
    assert "CFG-WEAK-CIPHER" in ids2
    exact_algs = {f.algorithm for f in report2.findings if f.finding_id == "CFG-WEAK-CIPHER"}
    assert exact_algs == {"RC4", "MD5"}, f"exact S1d must surface both RC4 and MD5: {exact_algs}"
    # Control: a real comment after a closed scalar is still stripped.
    stripped_ctl = posture._strip_comment("cipher: 'AES' # MD5", "yaml")
    assert "MD5" not in stripped_ctl
    _, ids_ctl = _scan_one(tmp_path, "dup_ctl", b"cipher: 'AES' # MD5\n", ".yml")
    assert "CFG-WEAK-CIPHER" not in ids_ctl


def test_yaml_double_quoted_backslash_escape(tmp_path: Path) -> None:
    """Same differential class as S1a/S1e for YAML double-quoted scalars
    (YAML 1.2 double-quoted style honors backslash escapes). Before the fix: the
    escaped quote closed the tracker string early and RC4 was stripped as a
    comment (findings=[])."""
    line = 'cipher: "AES\\" # RC4"'
    stripped = posture._strip_comment(line, "yaml")
    assert "RC4" in stripped, f"active token stripped as comment: {stripped!r}"
    report, ids = _scan_one(tmp_path, "yamlesc", (line + "\n").encode(), ".yaml")
    assert "CFG-WEAK-CIPHER" in ids
    weak = [f for f in report.findings if f.finding_id == "CFG-WEAK-CIPHER"]
    assert weak[0].algorithm == "RC4"
    # Control: real YAML comment after a closed double-quoted scalar stripped.
    _, ids2 = _scan_one(tmp_path, "yamlesc_ctl", b'cipher: "AES" # RC4\n', ".yaml")
    assert "CFG-WEAK-CIPHER" not in ids2


def test_pqk_whitespace_before_bom_detected(tmp_path: Path) -> None:
    """A .pqk vault
    with leading whitespace BEFORE the UTF-8 BOM must be detected. The content
    gate already passed such input, but utf-8-sig only strips a byte-0 BOM,
    leaving an embedded U+FEFF that made json.loads fail. Controls: plain and
    BOM-prefixed vaults still detected; binary / JSON-array / garbage content
    still skipped without findings (strict parse preserved)."""
    vault = json.dumps({
        "format": "pqenv-vault-v2", "kdf": "scrypt", "cipher": "aes-256-gcm",
        "route_id": "r", "payload_b64": "QUJD",
    }).encode()
    bom = b"\xef\xbb\xbf"
    # Whitespace before the BOM.
    p = tmp_path / "v_ws_bom.pqk"
    p.write_bytes(b"  \n" + bom + vault)
    ids = [f.finding_id for f in scan_path(p).findings]
    assert "PQENV-VAULT-ENCRYPTED" in ids, f"whitespace-before-BOM vault missed: {ids}"
    # Whitespace before AND after the BOM.
    p2 = tmp_path / "v_ws_bom2.pqk"
    p2.write_bytes(b"\t \r\n" + bom + b" \n" + vault)
    ids2 = [f.finding_id for f in scan_path(p2).findings]
    assert "PQENV-VAULT-ENCRYPTED" in ids2, f"ws+BOM+ws vault missed: {ids2}"
    # End-to-end variant: a real save_vault seal with whitespace+BOM prepended.
    from pqenv.keys import generate_signing_keypair
    from pqenv.keystore import save_vault
    from pqenv.suites import SuiteId

    keypair = generate_signing_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
    real = tmp_path / "real.key.pqk"
    save_vault(keypair, real, "synthetic-vault-passphrase-bom1")
    p3 = tmp_path / "real_ws_bom.key.pqk"
    p3.write_bytes(b" \t\r\n" + bom + real.read_bytes())
    ids3 = [f.finding_id for f in scan_path(p3).findings]
    assert "PQENV-VAULT-ENCRYPTED" in ids3, f"real seal with ws+BOM missed: {ids3}"
    # Controls preserved: plain and BOM-prefixed vaults still detected.
    p_plain = tmp_path / "v.pqk"
    p_plain.write_bytes(vault)
    assert "PQENV-VAULT-ENCRYPTED" in [f.finding_id for f in scan_path(p_plain).findings]
    p_bom = tmp_path / "v_bom.pqk"
    p_bom.write_bytes(bom + vault)
    assert "PQENV-VAULT-ENCRYPTED" in [f.finding_id for f in scan_path(p_bom).findings]
    # Controls preserved: binary / array / garbage still skipped, no findings.
    p_bin = tmp_path / "v_bin.pqk"
    p_bin.write_bytes(bytes(range(256)) * 4)
    assert scan_path(p_bin).findings == []
    p_arr = tmp_path / "v_arr.pqk"
    p_arr.write_bytes(b"[1,2,3]")
    assert scan_path(p_arr).findings == []
    p_garbage = tmp_path / "v_garbage.pqk"
    p_garbage.write_bytes(b"  \n" + bom + b"{not valid json")
    assert scan_path(p_garbage).findings == []
    p_soup = tmp_path / "v_soup.pqk"
    p_soup.write_bytes(b"\xbb\xbf{" + vault[1:])  # invalid UTF-8 -> decode fails
    assert scan_path(p_soup).findings == []


def test_strip_comment_family_aware_linear_time_sanity() -> None:
    """Quote tracking must preserve linear-time behavior: the
    family-aware quote tracker is a single O(1)-per-character pass. Adversarial
    quote/escape runs stay under a generous absolute cap, and an 8x size
    increase may not cost more than a loose 16x time bound (+ timer slack) —
    no tight/flaky ratio assertions."""
    escaped_quote = chr(92) + '"'  # backslash + quote, two characters
    patterns = [
        ('"' * 400_000, "nginx"),
        (escaped_quote * 200_000, "nginx"),  # 400 KB of escaped-quote pairs
        ("'" * 400_000, "yaml"),  # quote-doubling path
        ((chr(92) + "'") * 200_000, "toml"),
        ("a #" * 200_000, "nginx"),  # early-break comment path
    ]
    for line, family in patterns:
        t0 = time.perf_counter()
        posture._strip_comment(line, family)
        elapsed = time.perf_counter() - t0
        assert elapsed < 2.0, f"_strip_comment({family!r}) on {len(line)} chars took {elapsed:.2f}s"
    # Loose linearity sanity on the escaped-quote path (8x data).
    t_small0 = time.perf_counter()
    posture._strip_comment(escaped_quote * 50_000, "nginx")
    t_small = time.perf_counter() - t_small0
    t_large0 = time.perf_counter()
    posture._strip_comment(escaped_quote * 400_000, "nginx")
    t_large = time.perf_counter() - t_large0
    assert t_large < 16.0 * t_small + 0.05, f"non-linear scaling: {t_small:.4f}s -> {t_large:.4f}s"


def test_scan_path_adversarial_escape_line_bounded(tmp_path: Path) -> None:
    """Scan-level linear-performance sanity: a 1 MiB single-line .conf made of
    escaped-quote pairs must scan well under the generous cap (the family-aware
    tracker must not introduce super-linear behavior on escape-heavy input)."""
    p = tmp_path / "adv_escape.conf"
    p.write_bytes((chr(92) + '"').encode() * 500_000)
    t0 = time.perf_counter()
    report = scan_path(p)
    elapsed = time.perf_counter() - t0
    assert report.scanned_files == 1
    assert elapsed < SCAN_CAP_S, f"1 MiB escaped-quote line took {elapsed:.2f}s"

def test_weak_cipher_per_distinct_token_reporting_bounded(tmp_path: Path) -> None:
    """Weak-cipher findings use bounded per-distinct-token reporting (not one
    finding per file). Asserts: (a) repeated
    occurrences of the SAME token (same line, many lines, mixed case) yield
    exactly ONE finding — no unbounded duplicates; (b) each DISTINCT token is
    reported once, in first-seen order; (c) the per-file count stays within the
    documented cap under heavy repetition, with linear-time behavior; (d) real
    comments remain ignored. No existing assertion was weakened: no test in
    this file asserted the old one-per-file behavior (verified by grep)."""
    # (a) duplicates of one token: same line repeated + many lines + mixed case.
    dup = tmp_path / "dup.conf"
    dup.write_bytes(b"ssl_ciphers RC4:RC4:rc4:RC4;\n" + b"ssl_ciphers RC4;\n" * 200)
    report = scan_path(dup)
    weak = [f for f in report.findings if f.finding_id == "CFG-WEAK-CIPHER"]
    assert len(weak) == 1, f"duplicate occurrences created duplicate findings: {len(weak)}"
    assert weak[0].algorithm == "RC4"
    # (b) distinct tokens each reported once, first-seen order, across lines.
    multi = tmp_path / "multi.conf"
    multi.write_bytes(b"ssl_ciphers RC4:MD5:NULL;\nssl_ciphers MD5:EXPORT;\n")
    report_m = scan_path(multi)
    weak_m = [f for f in report_m.findings if f.finding_id == "CFG-WEAK-CIPHER"]
    assert [f.algorithm for f in weak_m] == ["RC4", "MD5", "NULL", "EXPORT"], (
        f"distinct tokens not reported once each in first-seen order: "
        f"{[f.algorithm for f in weak_m]}"
    )
    # (c) bound + linear behavior: every possible distinct token repeated heavily
    # (the regex alternation has exactly 10 distinct literals today).
    all_tokens = ("RC4 3DES DES-CBC3 DES-CBC EXPORT EXP ANULL ENULL NULL MD5 " * 5_000).encode()
    heavy = tmp_path / "heavy.conf"
    heavy.write_bytes(b"ssl_ciphers " + all_tokens + b";\n")
    t0 = time.perf_counter()
    report_h = scan_path(heavy)
    elapsed = time.perf_counter() - t0
    weak_h = [f for f in report_h.findings if f.finding_id == "CFG-WEAK-CIPHER"]
    assert len(weak_h) <= posture.MAX_WEAK_CIPHER_TOKENS_PER_FILE
    assert len(weak_h) == 10, f"expected all 10 distinct tokens once each: {len(weak_h)}"
    assert not any(f.finding_id == "CFG-WEAK-CIPHER-TRUNCATED" for f in report_h.findings)
    assert elapsed < SCAN_CAP_S, f"heavy weak-token file took {elapsed:.2f}s (super-linear?)"
    # (d) control: the same tokens inside real comments remain ignored.
    ctl = tmp_path / "ctl.conf"
    ctl.write_bytes(b"# ssl_ciphers RC4:MD5:NULL;\nssl_protocols TLSv1.3;\n")
    report_c = scan_path(ctl)
    assert not any(f.finding_id == "CFG-WEAK-CIPHER" for f in report_c.findings)


def test_dsa_import_fallback_tolerates_missing_module(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """When cryptography omits deprecated `dsa`, the real helper returns () and EC still works."""
    import sys
    from cryptography.hazmat.primitives import asymmetric as asym_mod

    key = ec.generate_private_key(ec.SECP384R1())
    cert_pem, _ = _self_signed_cert_pem(key)
    cert_file = tmp_path / "cert.pem"
    cert_file.write_bytes(cert_pem)

    monkeypatch.setattr(posture, "_DSA_TYPES_CACHE", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.dsa", None)
    monkeypatch.delattr(asym_mod, "dsa", raising=False)
    assert posture._dsa_public_key_types() == ()

    report = scan_path(cert_file)
    assert report.scanned_files == 1
    assert any("EC" in a.algorithm for a in report.assets)

    cert_der = x509.load_pem_x509_certificate(cert_pem).public_bytes(serialization.Encoding.DER)
    info = tp._parse_leaf_certificate(cert_der)
    assert info.public_key_type == "EC"


def test_dsa_positive_detection_when_available(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """When cryptography exposes `dsa`, posture flags CRYPTO-DSA-DEPRECATED and tls_probe labels DSA."""
    import warnings

    monkeypatch.setattr(posture, "_DSA_TYPES_CACHE", None)
    try:
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=UserWarning, module=r"cryptography\.")
            from cryptography.hazmat.primitives.asymmetric import dsa as _dsa
    except ImportError:
        pytest.skip("dsa module removed in this cryptography version")

    dsa_types = posture._dsa_public_key_types()
    assert dsa_types == (_dsa.DSAPublicKey,)

    dsa_key = _dsa.generate_private_key(key_size=2048)
    dsa_pub_file = tmp_path / "dsa_pub.pem"
    dsa_pub_file.write_bytes(
        dsa_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    report = scan_path(dsa_pub_file)
    assert any(f.finding_id == "CRYPTO-DSA-DEPRECATED" for f in report.findings)

    now = datetime.datetime.now(datetime.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dsa.local")])
    ca_key = ec.generate_private_key(ec.SECP256R1())
    dsa_cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(dsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    info = tp._parse_leaf_certificate(dsa_cert.public_bytes(serialization.Encoding.DER))
    assert info.public_key_type == "DSA"
    assert info.public_key_bits == 2048


def test_cli_help_emits_no_dsa_deprecation_warning() -> None:
    """Importing pqenv CLI must not emit cryptography's DSA deprecation warning on stderr."""
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-m", "pqenv", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0
    assert "DSA is deprecated" not in proc.stderr
    assert "CryptographyDeprecationWarning" not in proc.stderr
