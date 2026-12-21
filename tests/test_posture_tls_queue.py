# SPDX-License-Identifier: Apache-2.0
"""Adversarial & integration tests for posture scanner/CBOM, TLS probe, and queue simulator.

All seal calls pass an explicit PeerPolicy; loopback TLS probes opt in with
allow_private=True; mark_confirmed uses the envelope_sha3/version keyword arguments.

Covers:
- `posture.py`: vulnerable fixtures (RSA-1024, MD5, DES, TLSv1, unencrypted secp256r1 PEM,
  0-RTT early data, plaintext pqenv key, weak JWK) vs compliant PQ fixtures (ML-KEM-1024 /
  ML-DSA-87 envelopes, encrypted pqenv-vault-v2, TLS 1.3 + X25519MLKEM768) across all 4
  compliance profiles (`nsa-pp-26-4956`, `cnsa-2.0`, `eu-nis2`, `ncsc-uk`); CycloneDX 1.6 CBOM
  export validation; file-size skipping and binary safety.
- `tls_probe.py`: ephemeral localhost TLS servers (TLS 1.3-only with ECDSA P-384 vs forced
  TLS 1.2 with RSA-2048) verifying downgrade detection, certificate auditing, honest
  `pq_kex_probed is False` + `epistemic_note` reporting, and closed-port structured error handling.
- `queue_sim.py`: `run_adversarial_queue_demo` plus targeted adversarial scenarios for
  duplicate delivery, poison-pill injection, tampered payloads, and lost-ack redelivery
  proving exact-once delivery of valid business messages and zero provisional plaintext.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from pqenv.envelope import seal_envelope
from pqenv.errors import AdmissionError
from pqenv.keys import generate_encryption_keypair, generate_signing_keypair
from pqenv.keystore import save_vault
from pqenv.policy import PeerPolicy
from pqenv.posture import SUPPORTED_PROFILES, export_cyclonedx_cbom, scan_path
from pqenv.queue_sim import (
    OutboxPublisher,
    QueueEndpoint,
    SqliteInboxAdmitter,
    UntrustedQueueBroker,
    run_adversarial_queue_demo,
)
from pqenv.signed_policy import sign_policy_bundle
from pqenv.suites import SuiteId
from pqenv.tls_probe import probe_tls_endpoint


def _generate_self_signed_cert_pem(
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    *,
    common_name: str = "localhost",
) -> tuple[bytes, bytes]:
    """Generate ephemeral synthetic self-signed X.509 cert + private key PEM bytes."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return cert_pem, key_pem


class _EphemeralTlsServer:
    """Background localhost TLS test server with configurable min/max TLS versions."""

    def __init__(
        self,
        cert_path: Path,
        key_path: Path,
        *,
        min_version: ssl.TLSVersion,
        max_version: ssl.TLSVersion,
    ) -> None:
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = min_version
        self._ctx.maximum_version = max_version
        self._ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.05)
        self.port: int = int(self._sock.getsockname()[1])

        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                with self._ctx.wrap_socket(conn, server_side=True) as tls_conn:
                    try:
                        tls_conn.recv(16)
                    except OSError:
                        pass
            except (ssl.SSLError, OSError):
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def __enter__(self) -> _EphemeralTlsServer:
        self._thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# 1. posture.py & CycloneDX 1.6 CBOM export
# ---------------------------------------------------------------------------


def _populate_vulnerable_dir(vuln_dir: Path) -> None:
    vuln_dir.mkdir(parents=True, exist_ok=True)

    # Synthetic weak RSA-1024 cert + unencrypted private key
    rsa1024 = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    rsa_cert_pem, rsa_key_pem = _generate_self_signed_cert_pem(rsa1024, common_name="legacy.local")
    (vuln_dir / "rsa1024.pem").write_bytes(rsa_cert_pem + rsa_key_pem)

    # Synthetic unencrypted secp256r1 (P-256) PEM private key
    p256 = ec.generate_private_key(ec.SECP256R1())
    p256_pem = p256.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    (vuln_dir / "ec_p256.key").write_bytes(p256_pem)

    # Legacy TLS / MD5 / DES / CBC / 0-RTT / missing PQ group nginx config
    (vuln_dir / "nginx.conf").write_text(
        "\n".join(
            [
                "ssl_protocols TLSv1 TLSv1.2;",
                "ssl_ciphers DES-CBC3-SHA:MD5:TLS_RSA_WITH_AES_128_CBC_SHA;",
                "ssl_early_data on;",
                "ssl_ecdh_curve secp256r1;",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Weak plaintext JWK (P-256 with private field `d`)
    (vuln_dir / "weak_jwk.json").write_text(
        json.dumps({"kty": "EC", "crv": "P-256", "x": "AAAA", "y": "BBBB", "d": "CCCC"}),
        encoding="utf-8",
    )


def _populate_compliant_dir(comp_dir: Path) -> None:
    comp_dir.mkdir(parents=True, exist_ok=True)

    suite = SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384
    alice = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    policy = PeerPolicy.default("compliant-dir-policy")

    env = seal_envelope(
        b"compliant-payload", sender=alice, recipient=bob.public, context="prod", policy=policy
    )
    (comp_dir / "message.pqev1").write_bytes(env)

    # Encrypted pqenv-vault-v2 keystore saved with .json suffix so scanner inspects it.
    # Passphrase satisfies the seal-time policy (>=12 chars, not blocklisted).
    save_vault(alice, comp_dir / "alice.vault.json", "strong-vault-passphrase")

    # Signed policy bundle (v2, route-bound) allowing only ML-KEM-1024 / ML-DSA-87 suites.
    # D2: policy_id must equal route_id.
    route_id = "compliant-policy"
    policy = PeerPolicy.default(
        route_id,
        allowed_suites=(suite, SuiteId.PQONLY_MLKEM1024_MLDSA87),
    )
    bundle = sign_policy_bundle(
        policy, alice, route_id=route_id, reason="cnsa2-aligned", issued_at=1_700_000_000
    )
    bundle.save(comp_dir / "policy.signed.json")

    # Modern TLS 1.3 + hybrid PQ group config
    (comp_dir / "nginx.conf").write_text(
        "ssl_protocols TLSv1.3;\nssl_conf_command Groups X25519MLKEM768:SecP384r1MLKEM1024;\n",
        encoding="utf-8",
    )


def test_posture_scanner_all_profiles_and_cyclonedx_cbom(tmp_path: Path) -> None:
    vuln_dir = tmp_path / "vuln"
    comp_dir = tmp_path / "compliant"
    _populate_vulnerable_dir(vuln_dir)
    _populate_compliant_dir(comp_dir)

    assert SUPPORTED_PROFILES == {"nsa-pp-26-4956", "cnsa-2.0", "eu-nis2", "ncsc-uk"}

    for profile in sorted(SUPPORTED_PROFILES):
        v_report = scan_path(vuln_dir, profile=profile)
        c_report = scan_path(comp_dir, profile=profile)

        v_ids = {f.finding_id for f in v_report.findings}
        assert "CRYPTO-RSA-LT2048" in v_ids
        assert "PEM-UNENCRYPTED-PRIVATE-KEY" in v_ids
        assert "PP26-ECC-LT384" in v_ids
        assert "CFG-DEPRECATED-TLS" in v_ids
        assert "CFG-WEAK-CIPHER" in v_ids
        assert "CFG-CBC-OR-STATIC-RSA" in v_ids
        assert "CFG-TLS-0RTT-EARLY-DATA" in v_ids
        assert "CFG-MISSING-PQ-TLS-GROUP" in v_ids
        assert "JWK-PLAINTEXT-PRIVATE-KEY" in v_ids
        assert v_report.severity_counts["CRITICAL"] >= 4
        assert v_report.readiness_score < c_report.readiness_score

        c_ids = {f.finding_id for f in c_report.findings}
        assert "CFG-PQ-GROUP-CONFIGURED" in c_ids
        assert "PQENV-VAULT-ENCRYPTED" in c_ids
        assert c_report.severity_counts["CRITICAL"] == 0
        assert c_report.severity_counts["HIGH"] == 0

        # Validate CycloneDX 1.6 CBOM export for both reports
        cbom = export_cyclonedx_cbom(v_report)
        assert cbom["bomFormat"] == "CycloneDX"
        assert cbom["specVersion"] == "1.6"
        assert cbom["serialNumber"].startswith("urn:uuid:")
        assert cbom["version"] == 1
        meta_props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
        assert meta_props["pqenv:profile"] == profile
        assert int(meta_props["pqenv:scannedFiles"]) == v_report.scanned_files
        assert len(cbom["components"]) >= 4
        for comp in cbom["components"]:
            assert comp["type"] == "cryptographic-asset"
            assert comp["bom-ref"]
            assert "assetType" in comp["cryptoProperties"]
            assert comp["evidence"]["occurrences"]
            prop_names = {p["name"] for p in comp["properties"]}
            assert {"pqenv:algorithm", "pqenv:quantumSafe", "pqenv:hybrid"}.issubset(prop_names)
        # Must be cleanly JSON-serializable
        assert json.loads(json.dumps(cbom))["bomFormat"] == "CycloneDX"

        c_cbom = export_cyclonedx_cbom(c_report)
        assert any(
            any(p["name"] == "pqenv:quantumSafe" and p["value"] == "true" for p in comp["properties"])
            for comp in c_cbom["components"]
        )

    with pytest.raises(ValueError, match="Unsupported compliance profile"):
        scan_path(comp_dir, profile="unknown-profile")


def test_posture_scanner_profile_differentiation_size_skip_and_binary_safety(tmp_path: Path) -> None:
    # Suite 0x0001 envelope: LOW interim under nsa-pp-26-4956, HIGH under cnsa-2.0
    s1 = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
    a1 = generate_signing_keypair(s1)
    b1 = generate_encryption_keypair(s1)
    policy = PeerPolicy.default("posture-diff-policy")
    env_p = tmp_path / "interim.pqev1"
    env_p.write_bytes(
        seal_envelope(b"interim", sender=a1, recipient=b1.public, policy=policy)
    )

    r_pp26 = scan_path(env_p, profile="nsa-pp-26-4956")
    r_cnsa = scan_path(env_p, profile="cnsa-2.0")
    assert any(f.finding_id == "PP26-SUITE-0001-INTERIM" and f.severity == "LOW" for f in r_pp26.findings)
    assert any(f.finding_id == "CNSA2-SUITE-LEVEL" and f.severity == "HIGH" for f in r_cnsa.findings)

    # Size-skipping & binary safety
    safe_dir = tmp_path / "binary_and_size"
    safe_dir.mkdir()
    (safe_dir / "oversized.conf").write_bytes(b"ssl_protocols TLSv1;\n" * 100)
    (safe_dir / "garbage.pem").write_bytes(bytes(range(256)) * 2)
    (safe_dir / "garbage.json").write_bytes(b"\xff\xfe\x00\x01not-utf8-json")
    (safe_dir / "garbage.pqev1").write_bytes(b"BADMGC\x00\x01\x02\x03")
    git_dir = safe_dir / ".git"
    git_dir.mkdir()
    (git_dir / "ignored.conf").write_text("ssl_protocols SSLv3;\n", encoding="utf-8")

    rep = scan_path(safe_dir, max_file_bytes=600)
    assert rep.skipped_files == 1
    finding_ids = {f.finding_id for f in rep.findings}
    assert "SCAN-SKIPPED-OVERSIZED" in finding_ids
    assert "PQENV-BAD-MAGIC" in finding_ids
    assert "CFG-DEPRECATED-TLS" not in finding_ids  # .git ignored and oversized skipped


# ---------------------------------------------------------------------------
# 2. tls_probe.py (ephemeral localhost TLS 1.3 vs forced TLS 1.2 + closed port)
# ---------------------------------------------------------------------------


def test_tls_probe_tls13_only_vs_forced_tls12_and_closed_port(tmp_path: Path) -> None:
    # D7: synthetic loopback probes require explicit allow_private=True.
    # A. TLS 1.3-only endpoint with ECDSA P-384 cert
    p384_key = ec.generate_private_key(ec.SECP384R1())
    cert13_pem, key13_pem = _generate_self_signed_cert_pem(p384_key, common_name="localhost")
    cert13_p = tmp_path / "tls13_cert.pem"
    key13_p = tmp_path / "tls13_key.pem"
    cert13_p.write_bytes(cert13_pem)
    key13_p.write_bytes(key13_pem)

    with _EphemeralTlsServer(
        cert13_p,
        key13_p,
        min_version=ssl.TLSVersion.TLSv1_3,
        max_version=ssl.TLSVersion.TLSv1_3,
    ) as srv13:
        res13 = probe_tls_endpoint(
            "127.0.0.1",
            srv13.port,
            timeout=2.0,
            profile="nsa-pp-26-4956",
            server_hostname="localhost",
            cafile=cert13_p,
            allow_private=True,
        )
        assert res13.cert_verified is True
        assert res13.negotiated_version == "TLSv1.3"
        assert res13.tls12_fallback_accepted is False
        assert res13.pq_kex_probed is False
        assert "UNVERIFIED" in res13.pq_kex_status
        assert "pq_kex_probed=False" in res13.epistemic_note
        assert "key_share" in res13.epistemic_note
        assert res13.leaf_cert is not None
        assert res13.leaf_cert.public_key_type == "EC"
        assert res13.leaf_cert.public_key_bits == 384

        ids13 = {f.finding_id for f in res13.findings}
        assert "TLS-12-ONLY-NEGOTIATED" not in ids13
        assert "TLS-12-FALLBACK-ACCEPTED" not in ids13
        assert "TLS-CERT-ECC-P384-INTERIM" in ids13
        assert "TLS-HNDL-SINGLE-HOP-AND-0RTT-NOTE" in ids13

        # Probing without custom CA flags unverified chain yet still inspects leaf cert
        res13_unverified = probe_tls_endpoint(
            "127.0.0.1",
            srv13.port,
            timeout=2.0,
            server_hostname="localhost",
            allow_private=True,
        )
        assert res13_unverified.cert_verified is False
        assert res13_unverified.leaf_cert is not None
        assert any(f.finding_id == "TLS-CERT-UNVERIFIED" for f in res13_unverified.findings)

    # B. Forced TLS 1.2 endpoint with RSA-2048 cert
    rsa2048_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert12_pem, key12_pem = _generate_self_signed_cert_pem(rsa2048_key, common_name="localhost")
    cert12_p = tmp_path / "tls12_cert.pem"
    key12_p = tmp_path / "tls12_key.pem"
    cert12_p.write_bytes(cert12_pem)
    key12_p.write_bytes(key12_pem)

    with _EphemeralTlsServer(
        cert12_p,
        key12_p,
        min_version=ssl.TLSVersion.TLSv1_2,
        max_version=ssl.TLSVersion.TLSv1_2,
    ) as srv12:
        res12 = probe_tls_endpoint(
            "127.0.0.1",
            srv12.port,
            timeout=2.0,
            profile="nsa-pp-26-4956",
            server_hostname="localhost",
            cafile=cert12_p,
            allow_private=True,
        )
        assert res12.cert_verified is True
        assert res12.negotiated_version == "TLSv1.2"
        assert res12.tls12_fallback_accepted is True
        assert res12.pq_kex_probed is False
        assert res12.epistemic_note
        assert res12.leaf_cert is not None
        assert res12.leaf_cert.public_key_type == "RSA"
        assert res12.leaf_cert.public_key_bits == 2048

        ids12 = {f.finding_id for f in res12.findings}
        assert "TLS-12-ONLY-NEGOTIATED" in ids12
        assert "TLS-12-FALLBACK-ACCEPTED" in ids12
        assert "TLS-CERT-RSA-LT3072" in ids12
        assert json.loads(res12.to_json())["pq_kex_probed"] is False

    # C. Closed port: D7 — structured TlsProbeResult with probe_error, NO raw OSError.
    probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe_sock.bind(("127.0.0.1", 0))
    closed_port = int(probe_sock.getsockname()[1])
    probe_sock.close()

    res_closed = probe_tls_endpoint("127.0.0.1", closed_port, timeout=1.0, allow_private=True)
    assert res_closed.probe_error is not None  # structured error, no raw exception
    assert res_closed.epistemic_note  # epistemic note preserved
    assert res_closed.negotiated_version is None


# ---------------------------------------------------------------------------
# 3. queue_sim.py (adversarial broker + transactional outbox/inbox)
# ---------------------------------------------------------------------------


def test_queue_sim_adversarial_demo_invariants(tmp_path: Path) -> None:
    report = run_adversarial_queue_demo(db_dir=tmp_path / "queue_demo")
    assert all(report.invariants_verified.values()), f"Failed invariants: {report.invariants_verified}"
    assert set(report.admitted_msg_ids) == {"msg-1", "msg-2", "msg-cutover"}
    assert len(report.admitted_msg_ids) == 3
    assert report.cutover_reissue_count == 1
    assert report.to_dict()["deferred_preserved_msg_id"] == "msg-1"


def test_queue_sim_targeted_adversarial_scenarios(tmp_path: Path) -> None:
    suite = SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20
    alice = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    policy = PeerPolicy.default("queue-adv", required_context="queue:payments")

    broker = UntrustedQueueBroker()
    with (
        OutboxPublisher(tmp_path / "outbox.sqlite") as outbox,
        SqliteInboxAdmitter(
            tmp_path / "inbox.sqlite",
            recipient=bob,
            sender=alice.public,
            policy=policy,
            expected_context="queue:payments",
        ) as inbox,
    ):
        endpoint = QueueEndpoint(inbox)

        env_a = seal_envelope(b"PAY-A-500", sender=alice, recipient=bob.public, context="queue:payments", policy=policy)
        env_b = seal_envelope(b"PAY-B-900", sender=alice, recipient=bob.public, context="queue:payments", policy=policy)
        env_tamper = seal_envelope(b"PAY-TAMPER", sender=alice, recipient=bob.public, context="queue:payments", policy=policy)

        outbox.enqueue_envelope("order-A", int(suite), env_a)
        outbox.enqueue_envelope("order-B", int(suite), env_b)
        outbox.enqueue_envelope("order-tamper", int(suite), env_tamper)
        assert outbox.publish_pending(broker) == ["order-A", "order-B", "order-tamper"]

        # 1. Tamper payload in queue
        assert broker.inject_tamper_byte(120, msg_id="order-tamper")

        # 2. Inject high-priority poison-pill garbage ahead of valid messages
        broker.inject_garbage(b"\x00\xffPOISON_PILL_FRAME", msg_id="poison-1", priority=10)
        poison_out = endpoint.process_next(broker, now=10.0)
        assert poison_out.status == "REJECTED_FORMAT"
        assert poison_out.plaintext is None

        # 3. Lost ack + redelivery on order-A: poll, defer (crash before ack), deliver order-B
        polled_a = broker.poll(now=10.0)
        assert polled_a is not None
        tok_a, _ = polled_a
        assert tok_a.msg_id == "order-A"
        assert broker.defer(tok_a, backoff_s=2.0, now=10.0)

        out_b = endpoint.process_next(broker, now=10.5)
        assert out_b.status == "ADMITTED"
        assert out_b.msg_id == "order-B"
        assert out_b.plaintext == b"PAY-B-900"
        # mark_confirmed requires keyword-only envelope_sha3 + version fencing.
        rec_b = outbox.get_record("order-B")
        assert rec_b is not None
        outbox.mark_confirmed(
            "order-B", envelope_sha3=rec_b.envelope_sha3, version=rec_b.version
        )

        # Tampered order-tamper rejected with zero provisional plaintext
        out_t = endpoint.process_next(broker, now=10.6)
        assert out_t.status == "REJECTED_CRYPTO"
        assert out_t.plaintext is None

        # 4. order-A becomes visible again at t=12.5 and is delivered (attempt 2)
        out_a = endpoint.process_next(broker, now=12.5)
        assert out_a.status == "ADMITTED"
        assert out_a.msg_id == "order-A"
        assert out_a.delivery_attempt == 2
        assert out_a.plaintext == b"PAY-A-500"
        rec_a = outbox.get_record("order-A")
        assert rec_a is not None
        outbox.mark_confirmed(
            "order-A", envelope_sha3=rec_a.envelope_sha3, version=rec_a.version
        )

        # 5. Duplicate delivery of already-admitted order-A rejected with zero plaintext
        assert broker.inject_duplicate("order-A")
        dup_a = endpoint.process_next(broker, now=13.0)
        assert dup_a.status == "REJECTED_REPLAY"
        assert dup_a.plaintext is None

        # Already CONFIRMED message cannot be reissued in outbox
        with pytest.raises(AdmissionError, match="CONFIRMED"):
            outbox.authorize_reissue("order-A", int(suite), env_a)

        # Confirmation fencing — a wrong digest on a CONFIRMED row is rejected
        # (fail-closed; the status gate fires before the digest comparison).
        with pytest.raises(AdmissionError):
            outbox.mark_confirmed(
                "order-A",
                envelope_sha3=hashlib.sha3_256(b"wrong-digest").hexdigest(),
                version=rec_a.version,
            )

        # Exactly-once invariant: only valid business messages order-B and order-A admitted once each
        admitted_map = {mid: pt for mid, pt, _ in endpoint.admitted}
        assert len(endpoint.admitted) == 2
        assert admitted_map == {"order-A": b"PAY-A-500", "order-B": b"PAY-B-900"}
        assert broker.total_count() == 0
