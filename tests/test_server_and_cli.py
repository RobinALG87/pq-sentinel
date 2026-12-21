# SPDX-License-Identifier: Apache-2.0
"""End-to-end integration tests for PQSentinelServer HTTP API, Console HTML, and pqenv v2 CLI.

Exercises the hardened HTTP API (required scan_root, admin token, server-held key registry
with public-only keygen, key-ID-based seal/open/admit/provision, store-sourced policy, CSP
script-src 'self', TLS allowlist) and the hardened CLI (required
--policy/--route-id/--current-epoch/--admin-pub, file-based secrets instead of argv,
policy-apply). No private-key JSON appears in requests or expected responses; synthetic
keys only.
"""

from __future__ import annotations

import datetime as dt
import http.client
import ipaddress
import json
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pqenv.cli import main as cli_main
from pqenv.keys import generate_signing_keypair
from pqenv.policy import PeerPolicy
from pqenv.server import MAX_REQUEST_BODY_BYTES, create_server
from pqenv.suites import SuiteId

_ENV_ROOT = Path(__file__).resolve().parent.parent

TEST_TOKEN = "integration-bearer-token-0123456789abcdef"
TEST_ADMIN_TOKEN = "integration-admin-token-0123456789abcdef"


def _http_call(
    port: int,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10.0)
    try:
        hdrs = dict(headers or {})
        if body is not None and "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, raw
    finally:
        conn.close()


def _json_call(
    port: int,
    method: str,
    path: str,
    *,
    token: str | None = None,
    admin_token: str | None = None,
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    headers: dict[str, str] = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if admin_token is not None:
        headers["X-PQEnv-Admin-Token"] = admin_token
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    status, _, raw = _http_call(port, method, path, body=body, headers=headers)
    return status, json.loads(raw.decode("utf-8"))


def _make_ephemeral_tls_cert(tmp_path: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP384R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA384())
    )
    cert_path = tmp_path / "srv.crt"
    key_path = tmp_path / "srv.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_server_auth_security_bounds_and_console(tmp_path: Path) -> None:
    scan_root = tmp_path / "workspace"
    scan_root.mkdir()
    vuln_file = scan_root / "nginx.conf"
    vuln_file.write_text("ssl_protocols TLSv1 TLSv1.2;\nssl_ciphers DES-CBC3-SHA:MD5;\n", encoding="utf-8")

    with create_server(
        "127.0.0.1",
        0,
        data_dir=tmp_path / "data",
        token=TEST_TOKEN,
        scan_root=scan_root,
        admin_token=TEST_ADMIN_TOKEN,
    ) as srv:
        port = srv.server_address[1]
        srv.start_background()

        # 1. Unauthenticated GET / and /api/v1/health succeed with CSP & banner
        st, hdrs, html_bytes = _http_call(port, "GET", "/")
        assert st == 200
        assert "content-security-policy" in hdrs
        csp = hdrs["content-security-policy"]
        # script-src 'self' — no unsafe-inline
        assert "script-src 'self'" in csp
        assert "unsafe-inline" not in csp.split("script-src")[1].split(";")[0]
        assert "PQ-Sentinel" in html_bytes.decode("utf-8")
        # console HTML has no inline <script> block (external /console.js instead)
        html_text = html_bytes.decode("utf-8")
        assert 'src="/console.js"' in html_text

        # /console.js is a public route serving the external console JS
        st, _, js_bytes = _http_call(port, "GET", "/console.js")
        assert st == 200
        assert b"fetch(" in js_bytes or b"XMLHttpRequest" in js_bytes

        st, health = _json_call(port, "GET", "/api/v1/health")
        assert st == 200
        assert health["status"] == "ok"
        assert health["scan_root_confined"] is True
        assert {s["suite_id"] for s in health["suites"]} == {1, 2, 3, 4}

        # 2. Privileged routes reject missing or invalid bearer token
        st, err = _json_call(port, "GET", "/api/v1/routes")
        assert st == 401
        assert err["error_type"] == "Unauthorized"

        st, err = _json_call(port, "GET", "/api/v1/routes", token="wrong-token-value")
        assert st == 401

        st, routes_ok = _json_call(port, "GET", "/api/v1/routes", token=TEST_TOKEN)
        assert st == 200
        assert routes_ok == {"routes": []}

        # 2b. admin routes require BOTH bearer token AND admin token.
        #     Admin route with only bearer token -> 403.
        st, err = _json_call(
            port, "POST", "/api/v1/envelope/keygen", token=TEST_TOKEN, payload={"suite": 1}
        )
        assert st == 403

        # Admin route with both tokens -> 200 (public keys only, no private material)
        st, keygen = _json_call(
            port,
            "POST",
            "/api/v1/envelope/keygen",
            token=TEST_TOKEN,
            admin_token=TEST_ADMIN_TOKEN,
            payload={"suite": 1},
        )
        assert st == 200
        assert "signing_key_id" in keygen
        assert "signing_public" in keygen
        # NO private key material in the response
        assert "signing_private" not in keygen
        assert "encryption_private" not in keygen
        assert "seed_pq" not in json.dumps(keygen)
        assert "sk_cl" not in json.dumps(keygen)

        # 3. scan_root path confinement rejects escape
        st, err = _json_call(
            port,
            "POST",
            "/api/v1/posture/scan",
            token=TEST_TOKEN,
            payload={"target": str(tmp_path), "profile": "nsa-pp-26-4956"},
        )
        assert st == 403
        assert err["error_type"] == "Forbidden"

        # 4. In-scope posture scan + CycloneDX CBOM succeeds
        st, scan_res = _json_call(
            port,
            "POST",
            "/api/v1/posture/scan",
            token=TEST_TOKEN,
            payload={"target": ".", "profile": "nsa-pp-26-4956"},
        )
        assert st == 200
        assert scan_res["cbom"]["bomFormat"] == "CycloneDX"
        assert len(scan_res["report"]["findings"]) >= 1

        # 5. Malformed JSON & oversized request bounds
        st, _, _ = _http_call(
            port,
            "POST",
            "/api/v1/queue/demo",
            body=b"{not-valid-json",
            headers={"Authorization": f"Bearer {TEST_TOKEN}"},
        )
        assert st == 400

        oversized = b"{" + (b" " * (MAX_REQUEST_BODY_BYTES + 16))
        st, _, _ = _http_call(
            port,
            "POST",
            "/api/v1/queue/demo",
            body=oversized,
            headers={"Authorization": f"Bearer {TEST_TOKEN}"},
        )
        assert st == 413

        # 6. private-key JSON in request body is rejected (403) pre-dispatch
        kp = generate_signing_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
        st, err = _json_call(
            port,
            "POST",
            "/api/v1/envelope/seal",
            token=TEST_TOKEN,
            payload={
                "route_id": "r1",
                "sender_key": kp.to_dict(),  # private key JSON — must be rejected
                "recipient_key_id": "x",
                "plaintext": "hello",
            },
        )
        assert st == 403


def test_server_envelope_admission_killswitch_audit_tls_and_queue(tmp_path: Path) -> None:
    cert_path, key_path = _make_ephemeral_tls_cert(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(cert_path), str(key_path))

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    tls_port = int(listener.getsockname()[1])
    stop_evt = threading.Event()

    def _serve_tls() -> None:
        listener.settimeout(0.2)
        while not stop_evt.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls_conn:
                    tls_conn.settimeout(1.0)
                    time.sleep(0.05)
            except Exception:
                pass

    tls_thread = threading.Thread(target=_serve_tls, daemon=True)
    tls_thread.start()

    scan_root = tmp_path / "scan_root"
    scan_root.mkdir()

    try:
        with create_server(
            "127.0.0.1",
            0,
            data_dir=tmp_path / "srv",
            token=TEST_TOKEN,
            scan_root=scan_root,
            admin_token=TEST_ADMIN_TOKEN,
            tls_allowlist=[f"127.0.0.1:{tls_port}"],
            allow_private_tls=True,
        ) as srv:
            port = srv.server_address[1]
            srv.start_background()

            # --- Admin keygen: server-held keys, public-only response ---
            st, kg = _json_call(
                port,
                "POST",
                "/api/v1/envelope/keygen",
                token=TEST_TOKEN,
                admin_token=TEST_ADMIN_TOKEN,
                payload={"suite": int(SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20)},
            )
            assert st == 200, f"keygen: {st} {kg}"
            sender_key_id = kg["signing_key_id"]
            recipient_key_id = kg["encryption_key_id"]
            admin_key_id = kg["admin_key_id"]
            # response contains ONLY public keys + key IDs
            assert "signing_public" in kg
            assert "encryption_public" in kg
            assert "admin_public" in kg
            assert "signing_private" not in kg
            assert "encryption_private" not in kg
            assert "seed_pq" not in json.dumps(kg)
            assert "sk_cl" not in json.dumps(kg)

            # --- Admin provision: server-generated key IDs, server-built initial policy ---
            st, prov = _json_call(
                port,
                "POST",
                "/api/v1/routes/provision",
                token=TEST_TOKEN,
                admin_token=TEST_ADMIN_TOKEN,
                payload={
                    "route_id": "substation-alpha",
                    "sender_key_id": sender_key_id,
                    "recipient_key_id": recipient_key_id,
                    "admin_key_id": admin_key_id,
                    "expected_context": "grid-substation-cmd",
                },
            )
            assert st == 201, f"provision: {st} {prov}"
            assert prov["route"]["status"] == "ACTIVE"
            assert prov["route"]["active_epoch"] == 1  # D2: epoch exactly 1

            # --- Seal: server-held keys + store-sourced policy ---
            st, sealed1 = _json_call(
                port,
                "POST",
                "/api/v1/envelope/seal",
                token=TEST_TOKEN,
                payload={
                    "route_id": "substation-alpha",
                    "sender_key_id": sender_key_id,
                    "recipient_key_id": recipient_key_id,
                    "plaintext": "breaker-trip-test-1",
                },
            )
            assert st == 200, f"seal: {st} {sealed1}"
            env1_b64 = sealed1["envelope_b64"]

            st, inspected = _json_call(
                port, "POST", "/api/v1/envelope/inspect", token=TEST_TOKEN,
                payload={"envelope_b64": env1_b64},
            )
            assert st == 200
            assert inspected["info"]["suite_id"] == 4

            # --- Open: server-held keys + store-sourced policy/context ---
            st, opened = _json_call(
                port,
                "POST",
                "/api/v1/envelope/open",
                token=TEST_TOKEN,
                payload={
                    "route_id": "substation-alpha",
                    "envelope_b64": env1_b64,
                    "recipient_key_id": recipient_key_id,
                    "sender_key_id": sender_key_id,
                },
            )
            assert st == 200, f"open: {st} {opened}"
            assert opened["plaintext_utf8"] == "breaker-trip-test-1"

            # --- Admit: store-enforced policy, header_hash dedup identity ---
            st, adm1 = _json_call(
                port,
                "POST",
                "/api/v1/admit",
                token=TEST_TOKEN,
                payload={
                    "route_id": "substation-alpha",
                    "envelope_b64": env1_b64,
                    "recipient_key_id": recipient_key_id,
                    "sender_key_id": sender_key_id,
                },
            )
            assert st == 200, f"admit: {st} {adm1}"
            assert adm1["outcome"] == "ACCEPTED"
            # D3: msg_id_hex is the full 64-hex header_hash, not a caller id
            assert len(adm1["msg_id_hex"]) == 64

            # Replay same envelope -> DUPLICATE (dedup on header_hash)
            st, adm_dup = _json_call(
                port,
                "POST",
                "/api/v1/admit",
                token=TEST_TOKEN,
                payload={
                    "route_id": "substation-alpha",
                    "envelope_b64": env1_b64,
                    "recipient_key_id": recipient_key_id,
                    "sender_key_id": sender_key_id,
                },
            )
            assert st == 200
            assert adm_dup["outcome"] == "DUPLICATE"

            # Re-seal same plaintext -> NEW message (ciphertext-scoped, D3)
            st, sealed2 = _json_call(
                port,
                "POST",
                "/api/v1/envelope/seal",
                token=TEST_TOKEN,
                payload={
                    "route_id": "substation-alpha",
                    "sender_key_id": sender_key_id,
                    "recipient_key_id": recipient_key_id,
                    "plaintext": "breaker-trip-test-1",
                },
            )
            assert st == 200
            st, adm_reseal = _json_call(
                port,
                "POST",
                "/api/v1/admit",
                token=TEST_TOKEN,
                payload={
                    "route_id": "substation-alpha",
                    "envelope_b64": sealed2["envelope_b64"],
                    "recipient_key_id": recipient_key_id,
                    "sender_key_id": sender_key_id,
                },
            )
            assert st == 200
            assert adm_reseal["outcome"] == "ACCEPTED"  # new ciphertext = new message
            assert adm_reseal["msg_id_hex"] != adm1["msg_id_hex"]

            st, inbox = _json_call(port, "GET", "/api/v1/inbox?route_id=substation-alpha", token=TEST_TOKEN)
            assert st == 200
            assert len(inbox["records"]) == 2

            # --- Suspend & resume (admin-only) ---
            st, susp = _json_call(
                port, "POST", "/api/v1/routes/suspend",
                token=TEST_TOKEN, admin_token=TEST_ADMIN_TOKEN,
                payload={"route_id": "substation-alpha"},
            )
            assert st == 200
            assert susp["route"]["status"] == "SUSPENDED"
            st, resm = _json_call(
                port, "POST", "/api/v1/routes/resume",
                token=TEST_TOKEN, admin_token=TEST_ADMIN_TOKEN,
                payload={"route_id": "substation-alpha"},
            )
            assert st == 200
            assert resm["route"]["status"] == "ACTIVE"

            # Suspend without admin token -> 403
            st, _ = _json_call(
                port, "POST", "/api/v1/routes/suspend",
                token=TEST_TOKEN,
                payload={"route_id": "substation-alpha"},
            )
            assert st == 403

            # --- Emergency kill-switch: server-sign mode (registry-held admin key) ---
            st, ks = _json_call(
                port,
                "POST",
                "/api/v1/policy/killswitch",
                token=TEST_TOKEN,
                admin_token=TEST_ADMIN_TOKEN,
                payload={
                    "route_id": "substation-alpha",
                    "retire_suite": 4,
                    "reason": "Simulated cryptographic downgrade emergency",
                },
            )
            assert st == 200, f"killswitch: {st} {ks}"
            assert 4 in ks["updated_policy"]["retired_suites"]

            # After killswitch, seal under retired suite must fail (store policy)
            st, seal_fail = _json_call(
                port,
                "POST",
                "/api/v1/envelope/seal",
                token=TEST_TOKEN,
                payload={
                    "route_id": "substation-alpha",
                    "sender_key_id": sender_key_id,
                    "recipient_key_id": recipient_key_id,
                    "plaintext": "should-fail",
                },
            )
            assert st == 403, f"expected 403 after retirement, got {st}: {seal_fail}"

            # --- Audit chain verifies clean ---
            st, audit_res = _json_call(port, "GET", "/api/v1/audit/verify", token=TEST_TOKEN)
            assert st == 200
            assert audit_res["chain_status"]["valid"] is True
            assert audit_res["chain_status"]["total_events"] >= 4

            # --- TLS probe: exact allowlist match + allow_private_tls=True ---
            st, tls_res = _json_call(
                port,
                "POST",
                "/api/v1/tls/probe",
                token=TEST_TOKEN,
                payload={"host": "127.0.0.1", "port": tls_port, "timeout": 3.0},
            )
            assert st == 200, f"tls probe: {st} {tls_res}"
            assert tls_res["negotiated_version"] == "TLSv1.3"
            assert tls_res["pq_kex_probed"] is False

            # TLS probe to non-allowlisted target -> 403
            st, _ = _json_call(
                port,
                "POST",
                "/api/v1/tls/probe",
                token=TEST_TOKEN,
                payload={"host": "127.0.0.1", "port": 1, "timeout": 1.0},
            )
            assert st == 403

            # --- Adversarial queue demo (call shape preserved) ---
            st, q_demo = _json_call(port, "POST", "/api/v1/queue/demo", token=TEST_TOKEN, payload={})
            assert st == 200
            assert all(q_demo["invariants_verified"].values())
    finally:
        stop_evt.set()
        listener.close()
        tls_thread.join(timeout=2.0)


def test_cli_v2_end_to_end_workflows(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    keys_dir = tmp_path / "keys"
    assert cli_main(["keygen", "--suite", "hybrid-mlkem1024-x448-chacha20", "--name", "alice", "--out-dir", str(keys_dir)]) == 0
    assert cli_main(["keygen", "--suite", "hybrid-mlkem1024-x448-chacha20", "--name", "bob", "--out-dir", str(keys_dir)]) == 0
    assert cli_main(["keygen", "--suite", "hybrid-mlkem768-x25519", "--role", "sign", "--name", "admin", "--out-dir", str(keys_dir)]) == 0
    capsys.readouterr()

    # plaintext-export warning on keygen goes to stderr (F-07)
    # (keygen output above already emitted it; verified in test_cli_hardening.py)

    # --- Encrypted vault roundtrip + keyinfo + passphrase rotation ---
    # --passphrase argv is REFUSED; use --passphrase-file.
    pw_file = tmp_path / "pw1.txt"
    pw_file.write_text("initial-synth-pass-1\n", encoding="utf-8")
    pw_file2 = tmp_path / "pw2.txt"
    pw_file2.write_text("rotated-synth-pass-2\n", encoding="utf-8")

    vault_path = keys_dir / "alice.sign.key.pqk"
    assert cli_main(
        [
            "vault-seal",
            "-i",
            str(keys_dir / "alice.sign.key.json"),
            "-o",
            str(vault_path),
            "--passphrase-file",
            str(pw_file),
        ]
    ) == 0
    assert cli_main(["keyinfo", str(vault_path)]) == 0
    assert cli_main(
        [
            "vault-passwd",
            "-i",
            str(vault_path),
            "--old-passphrase-file",
            str(pw_file),
            "--new-passphrase-file",
            str(pw_file2),
        ]
    ) == 0
    restored_priv = tmp_path / "alice_restored.key.json"
    assert cli_main(
        [
            "vault-open",
            "-i",
            str(vault_path),
            "-o",
            str(restored_priv),
            "--passphrase-file",
            str(pw_file2),
        ]
    ) == 0
    assert json.loads(restored_priv.read_text(encoding="utf-8"))["key_id"] == json.loads(
        (keys_dir / "alice.sign.key.json").read_text(encoding="utf-8")
    )["key_id"]
    capsys.readouterr()

    # direct --passphrase argv is REFUSED (exit 2)
    refused_vault = tmp_path / "refused.pqk"
    try:
        cli_main(
            [
                "vault-seal",
                "-i",
                str(keys_dir / "alice.sign.key.json"),
                "-o",
                str(refused_vault),
                "--passphrase",
                "should-be-refused",
            ]
        )
        raise AssertionError("expected SystemExit(2) for refused --passphrase argv")
    except SystemExit as exc:
        assert exc.code == 2
    capsys.readouterr()

    # --- Explicit policy file for D1-compliant seal/open/stream ---
    policy_path = tmp_path / "cli_policy.json"
    PeerPolicy.default("cli-e2e-policy").save(policy_path)

    # --- Streaming PQEV2 roundtrip (--policy required) ---
    src_bin = tmp_path / "telemetry.bin"
    payload = secrets.token_bytes(10_000)
    src_bin.write_bytes(payload)
    stream_env = tmp_path / "telemetry.pqe2"
    stream_out = tmp_path / "telemetry_dec.bin"
    assert cli_main(
        [
            "stream-seal",
            "--sender-key",
            str(keys_dir / "alice.sign.key.json"),
            "--recipient-pub",
            str(keys_dir / "bob.enc.pub.json"),
            "--policy",
            str(policy_path),
            "--chunk-size",
            "4096",
            "--context",
            "cli-stream-v2",
            "-i",
            str(src_bin),
            "-o",
            str(stream_env),
        ]
    ) == 0
    assert cli_main(["stream-inspect", str(stream_env)]) == 0
    assert cli_main(
        [
            "stream-open",
            "--recipient-key",
            str(keys_dir / "bob.enc.key.json"),
            "--sender-pub",
            str(keys_dir / "alice.sign.pub.json"),
            "--policy",
            str(policy_path),
            "--context",
            "cli-stream-v2",
            "-i",
            str(stream_env),
            "-o",
            str(stream_out),
        ]
    ) == 0
    assert stream_out.read_bytes() == payload
    capsys.readouterr()

    # --- Signed policy v2 + killswitch (route-bound, D2) ---
    route_id = "substation"
    bundle1 = tmp_path / "policy_v1.bundle.json"
    bundle2 = tmp_path / "policy_v2.bundle.json"
    assert cli_main(
        [
            "policy-sign",
            "--admin-key",
            str(keys_dir / "admin.sign.key.json"),
            "--route-id",
            route_id,
            "--required-context",
            "grid-v2",
            "-o",
            str(bundle1),
        ]
    ) == 0
    # policy-verify requires route, epoch and explicit freshness skew
    assert cli_main(
        [
            "policy-verify",
            str(bundle1),
            "--admin-pub",
            str(keys_dir / "admin.sign.pub.json"),
            "--route-id",
            route_id,
            "--current-epoch",
            "0",
            "--max-clock-skew",
            "300",
        ]
    ) == 0
    assert cli_main(
        [
            "policy-killswitch",
            "--admin-key",
            str(keys_dir / "admin.sign.key.json"),
            "--route-id",
            route_id,
            "--bundle",
            str(bundle1),
            "--suite",
            "hybrid-mlkem1024-x448-chacha20",
            "--reason",
            "CLI drill",
            "-o",
            str(bundle2),
        ]
    ) == 0
    capsys.readouterr()
    assert cli_main(
        [
            "policy-verify",
            str(bundle2),
            "--admin-pub",
            str(keys_dir / "admin.sign.pub.json"),
            "--route-id",
            route_id,
            "--current-epoch",
            "1",
            "--max-clock-skew",
            "300",
            "--json",
        ]
    ) == 0
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["policy"]["epoch"] == 2

    # --- Admission DB + Audit verify via CLI ---
    db_path = tmp_path / "cli_admit.db"
    env_file = tmp_path / "msg.pqenv"
    in_msg = tmp_path / "msg.txt"
    in_msg.write_text("synthetic cli admission payload", encoding="utf-8")

    # Seal with explicit --policy
    admit_policy_path = tmp_path / "admit_policy.json"
    PeerPolicy.default("cli-admit-policy").save(admit_policy_path)
    assert cli_main(
        [
            "seal",
            "--sender-key",
            str(keys_dir / "alice.sign.key.json"),
            "--recipient-pub",
            str(keys_dir / "bob.enc.pub.json"),
            "--policy",
            str(admit_policy_path),
            "--context",
            "cli-admit",
            "-i",
            str(in_msg),
            "-o",
            str(env_file),
        ]
    ) == 0

    # admit-provision requires --admin-pub and --policy (epoch==1, policy_id==route_id)
    provision_policy_path = tmp_path / "provision_policy.json"
    PeerPolicy.default("cli-route").save(provision_policy_path)
    assert cli_main(
        [
            "admit-provision",
            "--db",
            str(db_path),
            "--route-id",
            "cli-route",
            "--sender-pub",
            str(keys_dir / "alice.sign.pub.json"),
            "--recipient-pub",
            str(keys_dir / "bob.enc.pub.json"),
            "--admin-pub",
            str(keys_dir / "admin.sign.pub.json"),
            "--policy",
            str(provision_policy_path),
            "--context",
            "cli-admit",
        ]
    ) == 0

    capsys.readouterr()
    assert cli_main(
        [
            "admit-deliver",
            "--db",
            str(db_path),
            "--route-id",
            "cli-route",
            "--recipient-key",
            str(keys_dir / "bob.enc.key.json"),
            "--sender-pub",
            str(keys_dir / "alice.sign.pub.json"),
            "-i",
            str(env_file),
            "--json",
        ]
    ) == 0
    deliv = json.loads(capsys.readouterr().out)
    assert deliv["outcome"] == "ACCEPTED"
    # D3: msg_id_hex is the full 64-hex header_hash
    assert len(deliv["msg_id_hex"]) == 64

    poll_dir = tmp_path / "polled"
    assert cli_main(["admit-poll", "--db", str(db_path), "--route-id", "cli-route", "--out-dir", str(poll_dir), "--json"]) == 0
    poll_data = json.loads(capsys.readouterr().out)
    assert len(poll_data["records"]) == 1
    assert any(poll_dir.iterdir())
    assert cli_main(["admit-quarantine", "--db", str(db_path), "--route-id", "cli-route", "--json"]) == 0
    capsys.readouterr()
    assert cli_main(["audit-verify", "--db", str(db_path), "--json"]) == 0
    audit_cli = json.loads(capsys.readouterr().out)
    assert audit_cli["valid"] is True

    # --- policy-apply with store-pinned trust ---
    # Sign an epoch-2 policy for cli-route and apply it via policy-apply.
    epoch2_policy_path = tmp_path / "epoch2_policy.json"
    base_policy = PeerPolicy.default("cli-route")
    epoch2_policy = base_policy.retire_suite(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
    epoch2_policy.save(epoch2_policy_path)
    epoch2_bundle = tmp_path / "epoch2.bundle.json"
    assert cli_main(
        [
            "policy-sign",
            "--admin-key",
            str(keys_dir / "admin.sign.key.json"),
            "--route-id",
            "cli-route",
            "--policy",
            str(epoch2_policy_path),
            "--reason",
            "cli epoch-2 update",
            "-o",
            str(epoch2_bundle),
        ]
    ) == 0
    assert cli_main(
        ["policy-apply", "--db", str(db_path), "--route-id", "cli-route", "-i", str(epoch2_bundle)]
    ) == 0
    capsys.readouterr()

    # --- Posture CBOM scan + queue demo + module invocation ---
    cbom_file = tmp_path / "cbom.json"
    scan_dir = tmp_path / "sample_code"
    scan_dir.mkdir()
    (scan_dir / "nginx.conf").write_text("ssl_protocols TLSv1 TLSv1.2;\nssl_ciphers DES-CBC3-SHA:MD5;\n", encoding="utf-8")
    capsys.readouterr()
    assert cli_main(["posture-scan", "--target", str(scan_dir), "--cbom-out", str(cbom_file), "--json"]) == 0
    posture_cli = json.loads(capsys.readouterr().out)
    assert len(posture_cli["findings"]) >= 1
    assert json.loads(cbom_file.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"

    assert cli_main(["queue-demo", "--json"]) == 0
    q_cli = json.loads(capsys.readouterr().out)
    assert all(q_cli["invariants_verified"].values())

    proc = subprocess.run(
        [sys.executable, "-m", "pqenv", "bench", "--iterations", "1", "--payload-bytes", "512"],
        cwd=_ENV_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "hybrid-mlkem1024-x448-chacha20" in proc.stdout
