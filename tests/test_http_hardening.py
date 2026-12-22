# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the hardened HTTP daemon and console (PQ-Sentinel pqenv v2).

Focused loopback tests for the HTTP boundary (server.py/console.py): private-key
rejection in request bodies, store-policy enforcement, admin authorization,
scan_root and junction/UNC safety, TLS probe allowlisting, strict HTTP framing,
Host validation, two-tier authentication rate limiting, the TOTAL per-request
read deadline with bounded handler concurrency, and the console CSP. All
keys/certs/tokens are freshly generated synthetic values; loopback (127.0.0.1)
only; every server is always shut down. No Docker, no external network, no real
credentials.

Run:
  PYTHONDONTWRITEBYTECODE=1 python -m pytest tests/test_http_hardening.py -p no:cacheprovider -v
"""

from __future__ import annotations

import base64
import http.client
import json
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from pqenv.console import CONSOLE_JS_ROUTE, render_console_html, render_console_js
from pqenv.keys import generate_signing_keypair
from pqenv.server import (
    ADMIN_TOKEN_HEADER,
    MAX_CONCURRENT_HANDLERS,
    MAX_REQUEST_BODY_BYTES,
    AuthRateLimiter,
    _DeadlineExceeded,
    _DeadlineReader,
    _find_private_key_field,
    create_server,
)
from pqenv.signed_policy import sign_policy_bundle
from pqenv.suites import SuiteId

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

TEST_TOKEN = "test-bearer-token-0123456789abcdef"
TEST_ADMIN_TOKEN = "test-admin-token-0123456789abcdef"
WRONG_TOKEN = "wrong-token"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ServerFixture:
    """A running loopback test server with guaranteed shutdown."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        admin_token: str | None = TEST_ADMIN_TOKEN,
        tls_allowlist: Any = None,
        allow_private_tls: bool = False,
        token: str = TEST_TOKEN,
        handler_read_deadline_seconds: float | None = None,
        max_concurrent_handlers: int | None = None,
    ) -> None:
        self.data_dir = tmp_path / "data"
        self.scan_root = tmp_path / "scan_root"
        self.scan_root.mkdir(parents=True, exist_ok=True)
        (self.scan_root / "inside.txt").write_text("synthetic inside file\n", encoding="utf-8")
        self.port = _free_port()
        extra: dict[str, Any] = {}
        if handler_read_deadline_seconds is not None:
            extra["handler_read_deadline_seconds"] = handler_read_deadline_seconds
        if max_concurrent_handlers is not None:
            extra["max_concurrent_handlers"] = max_concurrent_handlers
        self.server = create_server(
            "127.0.0.1",
            self.port,
            data_dir=self.data_dir,
            token=token,
            scan_root=self.scan_root,
            admin_token=admin_token,
            tls_allowlist=tls_allowlist,
            allow_private_tls=allow_private_tls,
            **extra,
        )
        self.server.start_background()
        self.token = token
        self.admin_token = admin_token
        # Wait for the listener to accept connections
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.05)

    @property
    def base(self) -> tuple[str, int]:
        return ("127.0.0.1", self.port)

    def close(self) -> None:
        try:
            self.server.shutdown()
        except Exception:
            pass
        try:
            self.server.server_close()
        except Exception:
            pass

    def __enter__(self) -> ServerFixture:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def http_req(
    fixture: ServerFixture,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | None = None,
    token: str | None = TEST_TOKEN,
    admin_token: str | None = None,
    headers: dict[str, str] | None = None,
    raw_body: bytes | None = None,
    raw_headers: list[tuple[str, str]] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Make an HTTP request via http.client; return (status, headers, body)."""
    conn = http.client.HTTPConnection("127.0.0.1", fixture.port, timeout=10)
    hdrs: dict[str, str] = {}
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    if admin_token is not None:
        hdrs[ADMIN_TOKEN_HEADER] = admin_token
    if headers:
        hdrs.update(headers)
    payload: bytes | None = None
    if raw_body is not None:
        payload = raw_body
    elif body is not None:
        payload = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    try:
        if raw_headers:
            # Use raw socket for full header control (duplicates etc.)
            conn.close()
            return _raw_http_req(fixture, method, path, raw_headers, payload or b"")
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
    finally:
        conn.close()


def _raw_http_req(
    fixture: ServerFixture,
    method: str,
    path: str,
    headers: list[tuple[str, str]],
    body: bytes,
) -> tuple[int, dict[str, str], bytes]:
    """Send a fully raw HTTP request (duplicate headers, unusual framing)."""
    with socket.create_connection(("127.0.0.1", fixture.port), timeout=10) as sock:
        lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{fixture.port}"]
        for k, v in headers:
            lines.append(f"{k}: {v}")
        lines.append("Connection: close")
        lines.append("")
        lines.append("")
        head = "\r\n".join(lines).encode("ascii")
        sock.sendall(head + body)
        chunks: list[bytes] = []
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks)
    # Parse status line + headers
    header_block, _, resp_body = raw.partition(b"\r\n\r\n")
    header_lines = header_block.split(b"\r\n")
    status = int(header_lines[0].split(b" ")[1])
    resp_headers: dict[str, str] = {}
    for line in header_lines[1:]:
        hk, _, hv = line.partition(b": ")
        resp_headers[hk.decode().lower()] = hv.decode()
    return status, resp_headers, resp_body


def raw_socket_exchange(
    fixture: ServerFixture, request_bytes: bytes, *, read_timeout: float = 5.0
) -> bytes:
    """Send raw bytes and read everything until close/timeout. Returns raw response."""
    with socket.create_connection(("127.0.0.1", fixture.port), timeout=read_timeout) as sock:
        sock.settimeout(read_timeout)
        sock.sendall(request_bytes)
        chunks: list[bytes] = []
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)


def provision_route(
    fixture: ServerFixture,
    route_id: str = "route-test",
    expected_context: str = "orders/lab",
) -> dict[str, str]:
    """Generate a server-held key set and provision a route. Returns key IDs."""
    status, _, body = http_req(
        fixture,
        "POST",
        "/api/v1/envelope/keygen",
        body={"suite": "0x0001"},
        admin_token=fixture.admin_token,
    )
    assert status == 200, f"keygen failed: {status} {body!r}"
    keygen = json.loads(body)
    key_ids = {
        "sender_key_id": keygen["signing_key_id"],
        "recipient_key_id": keygen["encryption_key_id"],
        "admin_key_id": keygen["admin_key_id"],
    }
    status, _, body = http_req(
        fixture,
        "POST",
        "/api/v1/routes/provision",
        body={
            "route_id": route_id,
            "sender_key_id": key_ids["sender_key_id"],
            "recipient_key_id": key_ids["recipient_key_id"],
            "admin_key_id": key_ids["admin_key_id"],
            "expected_context": expected_context,
        },
        admin_token=fixture.admin_token,
    )
    assert status == 201, f"provision failed: {status} {body!r}"
    return key_ids


# ---------------------------------------------------------------------------
# §1 — Private-key rejection in request bodies
# ---------------------------------------------------------------------------


class TestPrivateKeyRejection:
    """Any request containing private-key fields must be rejected (403)."""

    def test_sender_key_private_json_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            kp = generate_signing_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/seal",
                body={
                    "route_id": "r1",
                    "sender_key": kp.to_dict(),  # private key JSON — must be rejected
                    "recipient_pub": {},
                    "plaintext": "hello",
                },
            )
            assert status == 403, f"expected 403, got {status}: {body!r}"
            assert b"Private key" in body or b"private" in body.lower()

    def test_recipient_key_private_json_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/open",
                body={
                    "route_id": "r1",
                    "envelope_b64": base64.b64encode(b"x").decode(),
                    "recipient_key": {"seed_pq": "AAAA", "sk_cl": "BBBB"},
                    "sender_pub": {},
                },
            )
            assert status == 403, f"expected 403, got {status}: {body!r}"

    def test_admin_key_private_json_rejected_on_killswitch(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            kp = generate_signing_keypair(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/policy/killswitch",
                body={
                    "route_id": "r1",
                    "retire_suite": "0x0001",
                    "admin_key": kp.to_dict(),  # private admin key — must be rejected
                    "reason": "test",
                },
                admin_token=fx.admin_token,
            )
            assert status == 403, f"expected 403, got {status}: {body!r}"

    def test_seed_pq_field_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/seal",
                body={"route_id": "r1", "seed_pq": "AAAA", "plaintext": "x"},
            )
            assert status == 403

    def test_sk_cl_field_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/admit",
                body={"route_id": "r1", "sk_cl": "BBBB", "envelope_b64": "eA=="},
            )
            assert status == 403

    def test_nested_private_key_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/seal",
                body={
                    "route_id": "r1",
                    "outer": {"inner": {"seed_pq": "AAAA"}},
                    "plaintext": "x",
                },
            )
            assert status == 403

    # --- Private-key filter: nesting, exact/substring names, aliases ----------

    def test_private_key_deep_nesting_rejected(self, tmp_path: Path) -> None:
        """Key material nested beyond the old depth cap (10) must be 403."""
        with ServerFixture(tmp_path) as fx:
            deep: dict[str, Any] = {"sender_key": {"seed_pq": "TOPSECRET", "sk_cl": "TOPSECRET"}}
            for _ in range(12):
                deep = {"l": deep}
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                body={"envelope_b64": "QUJD", "deep": deep},
            )
            assert status == 403, f"expected 403, got {status}: {body!r}"

    def test_excessive_nesting_fails_closed(self, tmp_path: Path) -> None:
        """Nesting beyond the scan cap FAILS CLOSED (403), even with
        no key material present — deep content is never silently skipped."""
        with ServerFixture(tmp_path) as fx:
            deep: dict[str, Any] = {"note": "x"}
            for _ in range(150):
                deep = {"l": deep}
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                body={"envelope_b64": "QUJD", "deep": deep},
            )
            assert status == 403, f"expected 403 (fail closed), got {status}: {body!r}"

    @pytest.mark.parametrize("value", [None, "", {}, [], 0, False, ["TOPSECRET"]])
    def test_exact_field_flagged_regardless_of_value(
        self, tmp_path: Path, value: Any
    ) -> None:
        """Exact sensitive field names are flagged for ANY value."""
        with ServerFixture(tmp_path) as fx:
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                body={"envelope_b64": "QUJD", "sender_key": value},
            )
            assert status == 403, f"value={value!r}: expected 403, got {status}: {body!r}"

    @pytest.mark.parametrize(
        "value", [["TOPSECRET"], 12345, {"a": 1}, None, True]
    )
    def test_substring_field_flagged_for_all_value_types(
        self, tmp_path: Path, value: Any
    ) -> None:
        """Substring-matched names are flagged for ALL value types."""
        with ServerFixture(tmp_path) as fx:
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                body={"envelope_b64": "QUJD", "x_private_material": value},
            )
            assert status == 403, f"value={value!r}: expected 403, got {status}: {body!r}"
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                body={"envelope_b64": "QUJD", "my_seed_value": value},
            )
            assert status == 403, f"seed substring value={value!r}: expected 403, got {status}"

    @pytest.mark.parametrize(
        "field",
        ["mlkem_priv", "sk", "mldsa_priv", "ml_dsa_priv", "secret_key",
         "decapsulation_key", "private_key_pem", "slh_dsa_priv"],
    )
    def test_alternate_private_key_names_rejected(
        self, tmp_path: Path, field: str
    ) -> None:
        """Alternate private-key field names must be rejected."""
        with ServerFixture(tmp_path) as fx:
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                body={"envelope_b64": "QUJD", field: "TOPSECRET"},
            )
            assert status == 403, f"field={field!r}: expected 403, got {status}: {body!r}"

    def test_private_key_filter_unit_no_false_positives(self) -> None:
        """Unit: legitimate request shapes must NOT trip the hardened filter.

        Covers every legitimate field family of this API: key-ID references,
        signed-policy bundle keys, policy dict keys, scan/probe fields.
        """
        legit_key_ids = {
            "route_id": "r1",
            "sender_key_id": "a" * 64,
            "recipient_key_id": "b" * 64,
            "admin_key_id": "c" * 64,
            "envelope_b64": "QUJD",
            "plaintext": "hello",
            "expected_context": "orders/lab",
        }
        assert _find_private_key_field(legit_key_ids) is None
        legit_bundle = {
            "route_id": "r1",
            "bundle": {
                "format": "pqenv-signed-policy-v2",
                "policy": {
                    "format": "pqenv-policy-v1",
                    "policy_id": "r1",
                    "epoch": 1,
                    "allowed_suites": [1],
                    "retired_suites": [],
                    "archived_read_suites": [],
                    "revoked_key_ids": [],
                    "required_context": None,
                },
                "admin_key_id": "c" * 64,
                "suite_id": 1,
                "issued_at": 1,
                "reason": "test",
                "sig_pq_b64": "x",
                "sig_cl_b64": "y",
            },
        }
        assert _find_private_key_field(legit_bundle) is None
        legit_scan = {"profile": "nsa-pp-26-4956", "target": ".", "host": "127.0.0.1",
                      "port": 443, "timeout": 5.0, "server_hostname": "127.0.0.1",
                      "suite": "0x0001", "retire_suite": "0x0001", "reason": "r",
                      "archive_read": False, "allow_archive_read": False,
                      "archive_reason": "r", "msg_id_hex": "ab"}
        assert _find_private_key_field(legit_scan) is None
        # ...and the attack shapes ARE flagged (unit level)
        assert _find_private_key_field({"sender_key": None}) == "sender_key"
        assert _find_private_key_field({"x_private_material": [1]}) == "x_private_material"
        assert _find_private_key_field({"mlkem_priv": "x"}) == "mlkem_priv"
        assert _find_private_key_field({"sk": "x"}) == "sk"
        deep: dict[str, Any] = {"note": "x"}
        for _ in range(150):
            deep = {"l": deep}
        assert _find_private_key_field(deep) is not None  # fail closed on depth

    def test_keygen_returns_no_private_material(self, tmp_path: Path) -> None:
        """Admin keygen returns PUBLIC keys + key IDs only — never private JSON."""
        with ServerFixture(tmp_path) as fx:
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/keygen",
                body={"suite": "0x0001"},
                admin_token=fx.admin_token,
            )
            assert status == 200
            data = json.loads(body)
            serialized = json.dumps(data).lower()
            assert "seed_pq" not in serialized, "private seed leaked in keygen response"
            assert "sk_cl" not in serialized, "private classical key leaked in keygen response"
            assert "signing_private" not in serialized
            assert "encryption_private" not in serialized
            # Public keys and key IDs ARE present
            assert "signing_key_id" in data
            assert "encryption_key_id" in data
            assert "admin_key_id" in data
            assert "signing_public" in data
            assert "encryption_public" in data
            assert "admin_public" in data

    def test_unknown_key_id_fails_closed(self, tmp_path: Path) -> None:
        """Referencing a non-existent server-held key ID fails closed (400)."""
        with ServerFixture(tmp_path) as fx:
            key_ids = provision_route(fx)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/seal",
                body={
                    "route_id": "route-test",
                    "sender_key_id": "0" * 64,  # not in registry
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "plaintext": "hello",
                },
            )
            assert status == 400, f"expected 400, got {status}: {body!r}"


# ---------------------------------------------------------------------------
# §2 — Store-policy enforcement
# ---------------------------------------------------------------------------


class TestStorePolicyEnforcement:
    """seal/open/admit source policy from the store, never from the request body."""

    def test_seal_uses_store_policy_not_request_body(self, tmp_path: Path) -> None:
        """A request-body 'policy' field must not influence seal."""
        with ServerFixture(tmp_path) as fx:
            key_ids = provision_route(fx)
            # Seal with a request-body policy that tries to allow everything
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/seal",
                body={
                    "route_id": "route-test",
                    "sender_key_id": key_ids["sender_key_id"],
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "plaintext": "hello",
                    "policy": {  # attacker-supplied policy — must be IGNORED
                        "format": "pqenv-policy-v1",
                        "policy_id": "route-test",
                        "epoch": 999,
                        "allowed_suites": [1, 2, 3, 4],
                        "retired_suites": [],
                        "archived_read_suites": [],
                        "revoked_key_ids": [],
                        "required_context": None,
                    },
                },
            )
            # Seal should succeed (store policy allows suite 0x0001) but the
            # request-body policy must not have been used. We verify by
            # checking the response info reflects the STORE policy epoch (1).
            assert status == 200, f"seal failed: {status} {body!r}"
            data = json.loads(body)
            info = data["info"]
            # The store policy has epoch 1; the attacker policy claimed 999.
            if "policy_decision" in info:
                assert info["policy_decision"]["epoch"] == 1, (
                    f"request-body policy was used! epoch={info['policy_decision']['epoch']}"
                )

    def test_open_uses_store_expected_context(self, tmp_path: Path) -> None:
        """open must use the route's expected_context, not a request-body value."""
        with ServerFixture(tmp_path) as fx:
            key_ids = provision_route(fx, expected_context="orders/lab")
            # Seal first
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/seal",
                body={
                    "route_id": "route-test",
                    "sender_key_id": key_ids["sender_key_id"],
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "plaintext": "secret",
                },
            )
            assert status == 200
            env_b64 = json.loads(body)["envelope_b64"]
            # Open with a WRONG request-body expected_context — must be ignored,
            # the store's expected_context ("orders/lab") is used instead.
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/open",
                body={
                    "route_id": "route-test",
                    "envelope_b64": env_b64,
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "sender_key_id": key_ids["sender_key_id"],
                    "expected_context": "WRONG/CONTEXT",  # must be ignored
                },
            )
            assert status == 200, f"open failed: {status} {body!r}"
            data = json.loads(body)
            assert data["plaintext_utf8"] == "secret"

    def test_seal_unknown_route_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            key_ids = provision_route(fx)
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/seal",
                body={
                    "route_id": "nonexistent-route",
                    "sender_key_id": key_ids["sender_key_id"],
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "plaintext": "hello",
                },
            )
            assert status == 409  # AdmissionError -> 409 Conflict

    def test_archive_read_requires_admin_and_reason(self, tmp_path: Path) -> None:
        """archive_read=true without admin token or reason must be rejected."""
        with ServerFixture(tmp_path) as fx:
            key_ids = provision_route(fx)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/seal",
                body={
                    "route_id": "route-test",
                    "sender_key_id": key_ids["sender_key_id"],
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "plaintext": "secret",
                },
            )
            assert status == 200
            env_b64 = json.loads(body)["envelope_b64"]

            # archive_read=true WITHOUT admin token -> 403
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/open",
                body={
                    "route_id": "route-test",
                    "envelope_b64": env_b64,
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "sender_key_id": key_ids["sender_key_id"],
                    "archive_read": True,
                    "reason": "audit",
                },
                # no admin_token
            )
            assert status == 403, f"expected 403, got {status}"

            # archive_read=true WITH admin token but NO reason -> 400
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/open",
                body={
                    "route_id": "route-test",
                    "envelope_b64": env_b64,
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "sender_key_id": key_ids["sender_key_id"],
                    "archive_read": True,
                },
                admin_token=fx.admin_token,
            )
            assert status == 400, f"expected 400, got {status}"


# ---------------------------------------------------------------------------
# §3 — Admin authz + attacker bundle rejection
# ---------------------------------------------------------------------------


class TestAdminAuthz:
    """Admin routes require a separate admin token; bearer token alone is insufficient."""

    def test_admin_route_without_admin_token_403(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            # Valid bearer token but NO admin token on an admin route
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/routes/provision",
                body={"route_id": "r1"},
                # no admin_token
            )
            assert status == 403, f"expected 403, got {status}"

    def test_admin_route_with_wrong_admin_token_403(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/routes/provision",
                body={"route_id": "r1"},
                admin_token="wrong-admin-token",
            )
            assert status == 403

    def test_admin_routes_disabled_when_admin_token_unset(self, tmp_path: Path) -> None:
        """When admin_token is None, admin routes return 503 (disabled), not 200."""
        with ServerFixture(tmp_path, admin_token=None) as fx:
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/keygen",
                body={"suite": "0x0001"},
                # no admin token configured on server
            )
            assert status == 503, f"expected 503, got {status}: {body!r}"

    def test_admin_route_without_bearer_token_401(self, tmp_path: Path) -> None:
        """Admin token alone (without bearer) is still 401 — both are required."""
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/keygen",
                body={"suite": "0x0001"},
                token=None,  # no bearer
                admin_token=fx.admin_token,
            )
            assert status == 401

    def test_suspend_resume_require_admin(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            provision_route(fx)
            # suspend without admin token -> 403
            status, _, _ = http_req(
                fx, "POST", "/api/v1/routes/suspend", body={"route_id": "route-test"}
            )
            assert status == 403
            # suspend with admin token -> 200
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/routes/suspend",
                body={"route_id": "route-test", "reason": "test"},
                admin_token=fx.admin_token,
            )
            assert status == 200
            # resume with admin token -> 200
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/routes/resume",
                body={"route_id": "route-test", "reason": "test"},
                admin_token=fx.admin_token,
            )
            assert status == 200

    def test_keygen_requires_admin(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx, "POST", "/api/v1/envelope/keygen", body={"suite": "0x0001"}
            )
            assert status == 403

    def test_admin_keys_list_requires_admin(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(fx, "POST", "/api/v1/admin/keys", body={})
            assert status == 403
            status, _, body = http_req(
                fx, "POST", "/api/v1/admin/keys", body={}, admin_token=fx.admin_token
            )
            assert status == 200
            data = json.loads(body)
            assert "keys" in data
            # No private material in the listing
            assert "seed_pq" not in json.dumps(data).lower()


class TestAttackerBundleRejection:
    """Killswitch/policy-apply reject attacker-signed bundles (store-pinned trust)."""

    def test_attacker_signed_bundle_rejected(self, tmp_path: Path) -> None:
        """A bundle signed by an ATTACKER key must be rejected by store-pinned trust."""
        with ServerFixture(tmp_path) as fx:
            provision_route(fx)
            # Attacker generates their OWN key and signs a bundle
            attacker_kp = generate_signing_keypair(
                SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
            )
            from pqenv.policy import PeerPolicy

            attacker_policy = PeerPolicy.default(policy_id="route-test")
            attacker_policy = attacker_policy.retire_suite("0x0001")
            bundle = sign_policy_bundle(
                attacker_policy,
                attacker_kp,
                route_id="route-test",
                reason="attacker takeover",
            )
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/policy/killswitch",
                body={"route_id": "route-test", "bundle": bundle.to_dict()},
                admin_token=fx.admin_token,
            )
            # Must be rejected: the store-pinned admin key is NOT the attacker key
            assert status in (403, 409), f"expected 403/409, got {status}: {body!r}"

    def test_v1_bundle_rejected(self, tmp_path: Path) -> None:
        """pqenv-signed-policy-v1 bundles are rejected with a typed error."""
        with ServerFixture(tmp_path) as fx:
            provision_route(fx)
            v1_bundle = {
                "format": "pqenv-signed-policy-v1",
                "policy": {},
                "admin_key_id": "0" * 64,
                "suite_id": 1,
                "issued_at": 0,
                "reason": "old",
                "route_id": "route-test",
                "sig_pq_b64": "",
                "sig_cl_b64": "",
            }
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/policy/killswitch",
                body={"route_id": "route-test", "bundle": v1_bundle},
                admin_token=fx.admin_token,
            )
            assert status in (400, 403), f"expected 400/403, got {status}: {body!r}"

    def test_killswitch_server_sign_mode_works(self, tmp_path: Path) -> None:
        """Legitimate killswitch: server signs with registry-held admin key."""
        with ServerFixture(tmp_path) as fx:
            provision_route(fx)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/policy/killswitch",
                body={
                    "route_id": "route-test",
                    "retire_suite": "0x0001",
                    "reason": "synthetic test retirement",
                },
                admin_token=fx.admin_token,
            )
            assert status == 200, f"killswitch failed: {status} {body!r}"
            data = json.loads(body)
            assert data["mode"] == "server_signed"
            assert "bundle" in data
            assert data["bundle"]["format"] == "pqenv-signed-policy-v2"
            # Suite 0x0001 should now be retired
            assert 1 in data["updated_policy"]["retired_suites"]

    def test_killswitch_without_admin_token_403(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            provision_route(fx)
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/policy/killswitch",
                body={"route_id": "route-test", "retire_suite": "0x0001", "reason": "x"},
                # no admin token
            )
            assert status == 403

    def test_killswitch_allow_archive_read_requires_reason(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            provision_route(fx)
            # allow_archive_read=true without archive_reason -> 400
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/policy/killswitch",
                body={
                    "route_id": "route-test",
                    "retire_suite": "0x0001",
                    "reason": "test",
                    "allow_archive_read": True,
                },
                admin_token=fx.admin_token,
            )
            assert status == 400

    def test_policy_apply_requires_admin(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            provision_route(fx)
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/policy/apply",
                body={"route_id": "route-test", "bundle": {}},
                # no admin token
            )
            assert status == 403


# ---------------------------------------------------------------------------
# §4 — scan_root required + junction/UNC safety
# ---------------------------------------------------------------------------


class TestScanRootFailClosed:
    """scan_root is required; UNC/device/drive-relative targets rejected pre-resolve."""

    def test_create_server_without_scan_root_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="scan_root"):
            create_server(
                "127.0.0.1",
                _free_port(),
                data_dir=tmp_path / "d",
                token=TEST_TOKEN,
                scan_root=None,
            )

    def test_create_server_unc_scan_root_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="UNC"):
            create_server(
                "127.0.0.1",
                _free_port(),
                data_dir=tmp_path / "d",
                token=TEST_TOKEN,
                scan_root="\\\\localhost\\share",
            )

    def test_scan_inside_root_allowed(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/posture/scan",
                body={"target": ".", "profile": "nsa-pp-26-4956"},
            )
            assert status == 200, f"scan failed: {status} {body!r}"

    def test_scan_traversal_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            # A backslash is a path separator only on Windows. On POSIX the same string is
            # an ordinary (missing) file name inside scan_root, so it stays confined.
            backslash_status = 403 if sys.platform == "win32" else 404
            for target, expected in (
                ("..", 403),
                ("../outside", 403),
                ("..\\..\\outside", backslash_status),
                ("sub/../../outside", 403),
            ):
                status, _, _ = http_req(
                    fx,
                    "POST",
                    "/api/v1/posture/scan",
                    body={"target": target},
                )
                assert status == expected, f"target {target!r}: expected {expected}, got {status}"

    def test_scan_unc_target_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            for target in ("\\\\localhost\\share", "//localhost/share"):
                status, _, _ = http_req(
                    fx,
                    "POST",
                    "/api/v1/posture/scan",
                    body={"target": target},
                )
                assert status == 403, f"target {target!r}: expected 403, got {status}"

    def test_scan_device_target_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            for target in ("\\\\?\\C:\\windows", "\\\\.\\pipe\\test"):
                status, _, _ = http_req(
                    fx,
                    "POST",
                    "/api/v1/posture/scan",
                    body={"target": target},
                )
                assert status == 403, f"target {target!r}: expected 403, got {status}"

    def test_scan_drive_relative_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/posture/scan",
                body={"target": "C:foo"},
            )
            assert status == 403

    def test_scan_absolute_outside_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            outside = tmp_path / "outside_dir"
            outside.mkdir()
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/posture/scan",
                body={"target": str(outside)},
            )
            assert status == 403

    def test_scan_null_byte_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/posture/scan",
                body={"target": "foo\x00bar"},
            )
            assert status == 400


# ---------------------------------------------------------------------------
# §5 — TLS allowlist + private default
# ---------------------------------------------------------------------------


class TestTlsAllowlist:
    """TLS probe: exact allowlist, private default off, SNI == host."""

    def test_empty_allowlist_disables_probe(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path, tls_allowlist=None) as fx:
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/tls/probe",
                body={"host": "127.0.0.1", "port": 443},
            )
            assert status == 403, f"expected 403, got {status}: {body!r}"

    def test_non_allowlisted_target_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path, tls_allowlist=["127.0.0.1:9999"]) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/tls/probe",
                body={"host": "127.0.0.1", "port": 8443},  # not in allowlist
            )
            assert status == 403

    def test_allowlist_exact_match_required(self, tmp_path: Path) -> None:
        """Case variants and near-misses must not match."""
        with ServerFixture(tmp_path, tls_allowlist=["127.0.0.1:9999"]) as fx:
            # Wrong port
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/tls/probe",
                body={"host": "127.0.0.1", "port": 9998},
            )
            assert status == 403
            # Wrong host
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/tls/probe",
                body={"host": "localhost", "port": 9999},
            )
            assert status == 403

    def test_sni_mismatch_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path, tls_allowlist=["127.0.0.1:9999"]) as fx:
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/tls/probe",
                body={
                    "host": "127.0.0.1",
                    "port": 9999,
                    "server_hostname": "evil.example",  # SNI != host
                },
            )
            assert status == 400, f"expected 400, got {status}: {body!r}"

    def test_timeout_cap_enforced(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path, tls_allowlist=["127.0.0.1:9999"]) as fx:
            # timeout > 10s cap -> 400
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/tls/probe",
                body={"host": "127.0.0.1", "port": 9999, "timeout": 30.0},
            )
            assert status == 400

    def test_host_with_scheme_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path, tls_allowlist=["127.0.0.1:9999"]) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/tls/probe",
                body={"host": "https://127.0.0.1", "port": 9999},
            )
            assert status == 400

    def test_allowlisted_loopback_probe_without_private_opt_in(self, tmp_path: Path) -> None:
        """Allowlisted loopback target WITHOUT allow_private_tls: probe_tls_endpoint
        default (allow_private=False) rejects the private target — structured result,
        no connection made."""
        with ServerFixture(
            tmp_path, tls_allowlist=["127.0.0.1:9999"], allow_private_tls=False
        ) as fx:
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/tls/probe",
                body={"host": "127.0.0.1", "port": 9999, "timeout": 2.0},
            )
            # The endpoint is allowlisted so we get past the 403 gate; the TLS probe's
            # target policy then rejects the loopback target (structured result).
            assert status == 200, f"expected 200, got {status}: {body!r}"
            data = json.loads(body)
            # default rejects private targets before connecting
            finding_ids = [f.get("finding_id", "") for f in data.get("findings", [])]
            assert any("TARGET-REJECTED" in fid or "TARGET-INVALID" in fid for fid in finding_ids), (
                f"expected target rejection finding, got {finding_ids}"
            )

    def test_invalid_allowlist_entry_raises_at_startup(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="host:port"):
            create_server(
                "127.0.0.1",
                _free_port(),
                data_dir=tmp_path / "d",
                token=TEST_TOKEN,
                scan_root=tmp_path,
                tls_allowlist=["not-a-valid-entry"],
            )


# ---------------------------------------------------------------------------
# §6 — Strict HTTP framing / raw socket desync
# ---------------------------------------------------------------------------


class TestStrictFraming:
    """Strict Content-Length, TE rejection, 411, connection close on errors."""

    def test_duplicate_content_length_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, headers, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                raw_headers=[
                    ("Authorization", f"Bearer {TEST_TOKEN}"),
                    ("Content-Type", "application/json"),
                    ("Content-Length", "2"),
                    ("Content-Length", "50"),
                ],
                raw_body=b"{}",
            )
            assert status == 400, f"expected 400, got {status}"
            assert headers.get("connection", "").lower() == "close"

    def test_missing_content_length_411(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, headers, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                raw_headers=[
                    ("Authorization", f"Bearer {TEST_TOKEN}"),
                    ("Content-Type", "application/json"),
                    # NO Content-Length
                ],
                raw_body=b"{}",
            )
            assert status == 411, f"expected 411, got {status}"
            assert headers.get("connection", "").lower() == "close"

    def test_transfer_encoding_identity_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, headers, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                raw_headers=[
                    ("Authorization", f"Bearer {TEST_TOKEN}"),
                    ("Transfer-Encoding", "identity"),
                    ("Content-Length", "2"),
                ],
                raw_body=b"{}",
            )
            assert status == 400, f"expected 400, got {status}"
            assert headers.get("connection", "").lower() == "close"

    def test_transfer_encoding_chunked_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                raw_headers=[
                    ("Authorization", f"Bearer {TEST_TOKEN}"),
                    ("Transfer-Encoding", "chunked"),
                ],
                raw_body=b"2\r\n{}\r\n0\r\n\r\n",
            )
            assert status == 400

    @pytest.mark.parametrize("cl_value", ["+5", "-0", "+0", "5.5", "0x10", "1e3", ""])
    def test_noncanonical_content_length_rejected(
        self, tmp_path: Path, cl_value: str
    ) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                raw_headers=[
                    ("Authorization", f"Bearer {TEST_TOKEN}"),
                    ("Content-Length", cl_value),
                ],
                raw_body=b"{}",
            )
            assert status == 400, f"CL={cl_value!r}: expected 400, got {status}"

    def test_oversize_content_length_413(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, headers, _ = http_req(
                fx,
                "POST",
                "/api/v1/envelope/inspect",
                raw_headers=[
                    ("Authorization", f"Bearer {TEST_TOKEN}"),
                    ("Content-Length", str(2 * 1024 * 1024)),
                ],
                raw_body=b"",
            )
            assert status == 413
            assert headers.get("connection", "").lower() == "close"

    def test_oversize_body_real_client_receives_413(self, tmp_path: Path) -> None:
        """Integration regression (real-client 413 race): a real http.client
        that actually SENDS an oversized body (>1 MiB) must reliably receive
        the 413. Pre-fix the server raised 413 before reading the body and
        closed with unread bytes in the receive queue, RSTing the connection —
        the client died with ConnectionAbortedError [WinError 10053] in
        getresponse() instead of reading the 413 (reproduced against
        tests/test_server_and_cli.py::test_server_auth_security_bounds_and_console,
        ~1 in 6 runs). The response-first bounded drain fixes it. The existing
        no-body test above is preserved and only pays the short drain grace."""
        with ServerFixture(tmp_path) as fx:
            body = b"{" + (b" " * (MAX_REQUEST_BODY_BYTES + 16))  # 1 MiB + 17 bytes
            for attempt in range(5):
                conn = http.client.HTTPConnection("127.0.0.1", fx.port, timeout=15)
                try:
                    conn.putrequest("POST", "/api/v1/queue/demo")
                    conn.putheader("Authorization", f"Bearer {TEST_TOKEN}")
                    conn.putheader("Content-Type", "application/json")
                    conn.putheader("Content-Length", str(len(body)))
                    conn.endheaders(body)  # really sends the >1 MiB body
                    # Widen the pre-fix race window: let any RST arrive before
                    # reading. Post-fix this is a graceful FIN and the buffered
                    # 413 remains readable.
                    time.sleep(0.05)
                    resp = conn.getresponse()
                    data = resp.read()
                    assert resp.status == 413, (
                        f"attempt {attempt}: expected 413, got {resp.status}: {data[:200]!r}"
                    )
                    assert resp.getheader("Connection", "").lower() == "close"
                finally:
                    conn.close()

    def test_error_response_closes_connection_no_reparse(self, tmp_path: Path) -> None:
        """After a 401 with an unread body, the connection MUST close — leftover
        bytes must NOT be reparsed as a new request (desync prevention)."""
        with ServerFixture(tmp_path) as fx:
            # Send a POST with wrong token + a body, then pipeline a second request
            smuggled = (
                b"POST /api/v1/envelope/inspect HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Authorization: Bearer wrong-token\r\n"
                b"Content-Length: 4\r\n"
                b"\r\n"
                b"{}"  # body of first request
                b"GET /api/v1/health HTTP/1.1\r\n"  # smuggled second request
                b"Host: 127.0.0.1\r\n"
                b"\r\n"
            )
            raw = raw_socket_exchange(fx, smuggled)
            # The server should respond 401 and CLOSE. There must be exactly
            # ONE HTTP response in the stream (no second response from reparsing
            # the smuggled GET).
            response_count = raw.count(b"HTTP/1.1")
            assert response_count == 1, (
                f"expected exactly 1 response (connection closed after 401), "
                f"got {response_count}: {raw[:500]!r}"
            )
            assert b"401" in raw.split(b"\r\n")[0]

    def test_unauthenticated_body_not_drained_connection_closed(self, tmp_path: Path) -> None:
        """401 on POST with body: connection closed, body never reparsed."""
        with ServerFixture(tmp_path) as fx:
            req = (
                b"POST /api/v1/envelope/inspect HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Authorization: Bearer wrong\r\n"
                b"Content-Length: 100\r\n"
                b"\r\n"
                + b"A" * 100
                + b"GET /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n"
            )
            raw = raw_socket_exchange(fx, req)
            assert raw.count(b"HTTP/1.1") == 1, f"desync detected: {raw[:500]!r}"


# ---------------------------------------------------------------------------
# §7 — Malformed target + Host validation
# ---------------------------------------------------------------------------


class TestMalformedTargetAndHost:
    """urlsplit ValueError -> 400; Host/absolute-form authority validated."""

    def test_malformed_ipv6_url_returns_400_not_drop(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            raw = raw_socket_exchange(
                fx,
                b"GET http://[::1/api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            # Must get an HTTP 400 response, NOT a dropped connection (empty)
            assert len(raw) > 0, "connection dropped with no response (F9 regression)"
            assert b"400" in raw.split(b"\r\n")[0], f"expected 400, got: {raw[:200]!r}"

    def test_foreign_host_header_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "GET",
                "/api/v1/health",
                token=None,
                headers={"Host": "evil.example"},
            )
            assert status == 403, f"expected 403, got {status}"

    def test_localhost_host_header_allowed(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, _ = http_req(
                fx,
                "GET",
                "/api/v1/health",
                token=None,
                headers={"Host": f"localhost:{fx.port}"},
            )
            assert status == 200

    def test_absolute_form_foreign_authority_rejected(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            raw = raw_socket_exchange(
                fx,
                b"GET http://evil.example/api/v1/health HTTP/1.1\r\n"
                b"Host: evil.example\r\n\r\n",
            )
            assert b"403" in raw.split(b"\r\n")[0], f"expected 403, got: {raw[:200]!r}"

    def test_absolute_form_correct_authority_allowed(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            raw = raw_socket_exchange(
                fx,
                f"GET http://127.0.0.1:{fx.port}/api/v1/health HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{fx.port}\r\n\r\n".encode(),
            )
            assert b"200" in raw.split(b"\r\n")[0], f"expected 200, got: {raw[:200]!r}"

    # --- Host header edge cases -----------------------------------------------

    def test_missing_host_header_http11_rejected(self, tmp_path: Path) -> None:
        """HTTP/1.1 request with NO Host header -> 400 (RFC 9112 §3.2)."""
        with ServerFixture(tmp_path) as fx:
            raw = raw_socket_exchange(
                fx,
                b"GET /api/v1/routes HTTP/1.1\r\n"
                b"Authorization: Bearer " + TEST_TOKEN.encode() + b"\r\n"
                b"Connection: close\r\n\r\n",
            )
            assert len(raw) > 0, "connection dropped with no response"
            assert b"400" in raw.split(b"\r\n")[0], f"expected 400, got: {raw[:200]!r}"

    def test_duplicate_host_headers_rejected(self, tmp_path: Path) -> None:
        """Duplicate Host headers -> 400 (no first/last-wins differential)."""
        with ServerFixture(tmp_path) as fx:
            raw = raw_socket_exchange(
                fx,
                b"GET /api/v1/health HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Host: evil.example\r\n\r\n",
            )
            assert len(raw) > 0, "connection dropped with no response"
            assert b"400" in raw.split(b"\r\n")[0], f"expected 400, got: {raw[:200]!r}"

    def test_host_header_wrong_port_rejected(self, tmp_path: Path) -> None:
        """A Host port that does not match the bound port -> 403."""
        with ServerFixture(tmp_path) as fx:
            wrong_port = fx.port + 1 if fx.port < 65535 else fx.port - 1
            raw = raw_socket_exchange(
                fx,
                f"GET /api/v1/health HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{wrong_port}\r\n\r\n".encode(),
            )
            assert b"403" in raw.split(b"\r\n")[0], f"expected 403, got: {raw[:200]!r}"

    def test_host_header_correct_port_allowed(self, tmp_path: Path) -> None:
        """Control: Host with the correct bound port is accepted."""
        with ServerFixture(tmp_path) as fx:
            raw = raw_socket_exchange(
                fx,
                f"GET /api/v1/health HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{fx.port}\r\nConnection: close\r\n\r\n".encode(),
            )
            assert b"200" in raw.split(b"\r\n")[0], f"expected 200, got: {raw[:200]!r}"

    def test_http10_without_host_still_works(self, tmp_path: Path) -> None:
        """Control: HTTP/1.0 requests may omit Host (RFC 9112 §3.2 scopes the
        requirement to HTTP/1.1) — the new check must not over-block."""
        with ServerFixture(tmp_path) as fx:
            raw = raw_socket_exchange(
                fx,
                b"GET /api/v1/health HTTP/1.0\r\n\r\n",
            )
            assert b"200" in raw.split(b"\r\n")[0], f"expected 200, got: {raw[:200]!r}"


# ---------------------------------------------------------------------------
# §8 — Auth rate limiting
# ---------------------------------------------------------------------------


class TestAuthRateLimit:
    """TWO-TIER lockout.

    Tier 1: per (client IP, hashed attempted credential) buckets, checked
    BEFORE verification — 10 failures/60s for ONE credential -> 60s lockout of
    THAT bucket (429). Tier 2: aggregate per-IP wrong-credential counter,
    checked ONLY AFTER a failed verification — 10 aggregate failures (e.g.
    rotating distinct wrong tokens) -> 429 for subsequent wrong attempts,
    while the correct credential still returns 200 (H3c). Spoofed forwarding
    headers and reconnects do not bypass (client key is the IP only). The raw
    credential is never stored; both maps have bounded cardinality.
    """

    def test_lockout_after_threshold_failures_same_credential(self, tmp_path: Path) -> None:
        """10 failures with the SAME wrong token -> that credential gets 429.

        Two-tier flow: attempts 1..9 -> 401; the 10th (threshold-reaching)
        attempt records both tiers and returns 429; later attempts with that
        credential hit the tier-1 precheck -> 429."""
        with ServerFixture(tmp_path) as fx:
            for i in range(9):
                status, _, _ = http_req(
                    fx, "GET", "/api/v1/routes", token=WRONG_TOKEN
                )
                assert status == 401, f"attempt {i}: expected 401, got {status}"
            # 10th attempt reaches the threshold -> lockout active -> 429
            status, _, body = http_req(
                fx, "GET", "/api/v1/routes", token=WRONG_TOKEN
            )
            assert status == 429, f"expected 429 at threshold, got {status}: {body!r}"
            # 11th attempt -> tier-1 precheck -> 429
            status, _, _ = http_req(
                fx, "GET", "/api/v1/routes", token=WRONG_TOKEN
            )
            assert status == 429, f"expected 429 from precheck, got {status}"

    def test_correct_token_not_locked_out_by_wrong_token_flood(self, tmp_path: Path) -> None:
        """A wrong-token flood must NOT lock out the
        correct credential (a shared per-IP counter would allow exactly that
        local lockout DoS). The flooded wrong credential stays locked out in
        its own bucket; the aggregate lockout is checked only after FAILED
        verification, so the correct token still returns 200."""
        with ServerFixture(tmp_path) as fx:
            statuses = []
            for _ in range(10):
                status, _, _ = http_req(fx, "GET", "/api/v1/routes", token=WRONG_TOKEN)
                statuses.append(status)
            assert statuses[:9] == [401] * 9, f"early attempts must be 401: {statuses}"
            assert statuses[9] == 429, f"threshold-reaching attempt must be 429: {statuses}"
            # The CORRECT token must still be authorized (P3-7 fix) — the
            # aggregate lockout is checked only after FAILED verification.
            status, _, body = http_req(fx, "GET", "/api/v1/routes", token=TEST_TOKEN)
            assert status == 200, f"correct token locked out by flood: {status} {body!r}"
            # ...while the flooded wrong credential remains locked out (429).
            status, _, _ = http_req(fx, "GET", "/api/v1/routes", token=WRONG_TOKEN)
            assert status == 429, f"expected 429 for the flooded credential, got {status}"

    def test_rotating_wrong_tokens_aggregate_throttled_correct_exempt(self, tmp_path: Path) -> None:
        """10 ROTATING distinct wrong tokens from one IP
        must trip the aggregate per-IP tier (429 for subsequent wrong attempts),
        while the correct token still returns 200 during the aggregate lockout
        (H3c preserved — the aggregate is checked only after failed
        verification, never before valid-credential verification)."""
        with ServerFixture(tmp_path) as fx:
            statuses = []
            for i in range(10):
                status, _, _ = http_req(
                    fx, "GET", "/api/v1/routes", token=f"{WRONG_TOKEN}-rot{i}"
                )
                statuses.append(status)
            assert statuses[:9] == [401] * 9, f"early rotating attempts must be 401: {statuses}"
            assert statuses[9] == 429, f"10th rotating attempt must trip the aggregate: {statuses}"
            # 11th DISTINCT wrong token: its own tier-1 bucket is clean, but the
            # aggregate lockout (checked post-verification-failure) -> 429.
            status, _, _ = http_req(
                fx, "GET", "/api/v1/routes", token=f"{WRONG_TOKEN}-rot11"
            )
            assert status == 429, f"aggregate lockout did not throttle rotating token: {status}"
            # The correct token still returns 200 — repeatedly — during the
            # aggregate lockout (no local lockout DoS).
            for _ in range(2):
                status, _, body = http_req(fx, "GET", "/api/v1/routes", token=TEST_TOKEN)
                assert status == 200, (
                    f"correct token blocked during aggregate lockout: {status} {body!r}"
                )

    def test_aggregate_counts_only_failed_verifications(self, tmp_path: Path) -> None:
        """Successful verifications must not increment (or be blocked by) the
        aggregate tier: interleaved correct auths keep working, and the
        aggregate still trips on the 10th wrong attempt."""
        with ServerFixture(tmp_path) as fx:
            for i in range(9):
                status, _, _ = http_req(
                    fx, "GET", "/api/v1/routes", token=f"{WRONG_TOKEN}-mix{i}"
                )
                assert status == 401
                status, _, _ = http_req(fx, "GET", "/api/v1/routes", token=TEST_TOKEN)
                assert status == 200, f"correct auth blocked at mix {i}: {status}"
            # aggregate now holds 9 failures; the 10th wrong attempt trips it
            status, _, _ = http_req(fx, "GET", "/api/v1/routes", token=f"{WRONG_TOKEN}-mix9")
            assert status == 429, f"expected aggregate 429, got {status}"
            status, _, _ = http_req(fx, "GET", "/api/v1/routes", token=TEST_TOKEN)
            assert status == 200, f"correct token blocked by aggregate: {status}"

    def test_spoofed_forwarding_headers_do_not_bypass(self, tmp_path: Path) -> None:
        """Spoofed X-Forwarded-For/X-Real-IP/Forwarded do
        not change the client key — the flooded credential stays locked out."""
        with ServerFixture(tmp_path) as fx:
            statuses = []
            for i in range(10):
                status, _, _ = http_req(
                    fx, "GET", "/api/v1/routes", token=WRONG_TOKEN,
                    headers={"X-Forwarded-For": f"10.0.0.{i}",
                             "X-Real-IP": f"10.0.0.{i}",
                             "Forwarded": f"for=10.0.0.{i}"},
                )
                statuses.append(status)
            assert statuses[:9] == [401] * 9, f"early attempts must be 401: {statuses}"
            assert statuses[9] == 429, f"threshold-reaching attempt must be 429: {statuses}"
            status, _, _ = http_req(
                fx, "GET", "/api/v1/routes", token=WRONG_TOKEN,
                headers={"X-Forwarded-For": "1.2.3.4"},
            )
            assert status == 429, f"spoofed headers bypassed the bucket: {status}"

    def test_reconnect_does_not_bypass(self, tmp_path: Path) -> None:
        """Every http_req is a NEW connection (new
        ephemeral source port); the IP-keyed bucket still locks out."""
        with ServerFixture(tmp_path) as fx:
            for _ in range(10):
                http_req(fx, "GET", "/api/v1/routes", token=WRONG_TOKEN)
            status, _, _ = http_req(fx, "GET", "/api/v1/routes", token=WRONG_TOKEN)
            assert status == 429, f"reconnect bypassed the bucket: {status}"

    def test_rate_limit_buckets_never_contain_raw_token(self, tmp_path: Path) -> None:
        """The limiter must store only (IP, keyed-hash) tier-1
        buckets and plain-IP aggregate keys — never the raw credential."""
        with ServerFixture(tmp_path) as fx:
            for _ in range(3):
                http_req(fx, "GET", "/api/v1/routes", token=WRONG_TOKEN)
            limiter = fx.server.rate_limiter
            keys = list(limiter._failures.keys()) + list(limiter._lockouts.keys())
            assert keys, "expected at least one tracked bucket"
            for key in keys:
                assert isinstance(key, tuple) and len(key) == 2, f"unexpected bucket key: {key!r}"
                ip, cred_hash = key
                assert ip == "127.0.0.1"
                assert len(cred_hash) == 64 and all(c in "0123456789abcdef" for c in cred_hash), (
                    f"credential bucket is not a sha256 hex digest: {cred_hash!r}"
                )
                assert WRONG_TOKEN not in cred_hash and TEST_TOKEN not in cred_hash
            # aggregate tier-2 maps are keyed by client IP only
            agg_keys = list(limiter._agg_failures.keys()) + list(limiter._agg_lockouts.keys())
            assert set(agg_keys) == {"127.0.0.1"}, f"unexpected aggregate keys: {agg_keys!r}"
            # the raw tokens must not appear anywhere in the limiter state
            state_repr = (
                repr(limiter._failures) + repr(limiter._lockouts)
                + repr(limiter._agg_failures) + repr(limiter._agg_lockouts)
            )
            assert WRONG_TOKEN not in state_repr and TEST_TOKEN not in state_repr

    def test_rate_limiter_unit_aggregate_bounded_cardinality(self) -> None:
        """Unit: the aggregate per-IP maps are bounded independently of the
        tier-1 maps (oldest evicted beyond the cap)."""
        limiter = AuthRateLimiter(
            window_seconds=60.0,
            lockout_threshold=5,
            lockout_duration_seconds=60.0,
            max_tracked_clients=10,
        )
        for i in range(50):
            limiter.record_aggregate_failure(f"ip-{i}")
        total = len(limiter._agg_failures) + len(limiter._agg_lockouts)
        assert total <= 10, f"aggregate cardinality not bounded: {total}"
        # aggregate recording must not touch the tier-1 maps
        assert not limiter._failures and not limiter._lockouts

    def test_rate_limiter_unit_aggregate_per_ip_partition(self) -> None:
        """Unit: the aggregate lockout is per IP — one IP's lockout does not
        affect another IP; the threshold-reaching call reports the trigger."""
        limiter = AuthRateLimiter(lockout_threshold=3, lockout_duration_seconds=60.0)
        assert limiter.record_aggregate_failure("ip1") is False
        assert limiter.record_aggregate_failure("ip1") is False
        assert limiter.record_aggregate_failure("ip1") is True  # threshold reached
        assert limiter.is_aggregate_locked_out("ip1")
        assert not limiter.is_aggregate_locked_out("ip2"), "aggregate leaked across IPs"

    def test_rate_limiter_unit_success_clears_only_credential_bucket(self) -> None:
        """Unit: success clears ONLY the relevant tier-1 bucket — never the
        aggregate tier (the aggregate counts only failed verifications and
        is checked only post-failure)."""
        limiter = AuthRateLimiter(lockout_threshold=3, lockout_duration_seconds=60.0)
        for _ in range(3):
            limiter.record_failure("ip1", "hashA")
            limiter.record_aggregate_failure("ip1")
        assert limiter.is_locked_out("ip1", "hashA")
        assert limiter.is_aggregate_locked_out("ip1")
        limiter.record_success("ip1", "hashA")
        assert not limiter.is_locked_out("ip1", "hashA")
        assert limiter.is_aggregate_locked_out("ip1"), (
            "success must not clear the aggregate tier"
        )

    def test_rate_limiter_unit_bounded_cardinality(self) -> None:
        """AuthRateLimiter evicts oldest tier-1 buckets beyond the cap."""
        limiter = AuthRateLimiter(
            window_seconds=60.0,
            lockout_threshold=5,
            lockout_duration_seconds=60.0,
            max_tracked_clients=10,
        )
        for i in range(50):
            limiter.record_failure(f"client-{i}", f"hash-{i}")
        # Cardinality must be bounded
        total = len(limiter._failures) + len(limiter._lockouts)
        assert total <= 10, f"cardinality not bounded: {total}"

    def test_rate_limiter_unit_partitioned_per_credential(self) -> None:
        """Unit: failures for one credential never lock out another credential
        from the same IP; success clears only the relevant bucket."""
        limiter = AuthRateLimiter(lockout_threshold=3, lockout_duration_seconds=60.0)
        for _ in range(3):
            limiter.record_failure("ip1", "hashA")
        assert limiter.is_locked_out("ip1", "hashA")
        assert not limiter.is_locked_out("ip1", "hashB"), "partition leaked across credentials"
        assert not limiter.is_locked_out("ip2", "hashA"), "partition leaked across IPs"
        # success clears ONLY the relevant bucket
        limiter.record_success("ip1", "hashA")
        assert not limiter.is_locked_out("ip1", "hashA")
        limiter.record_failure("ip1", "hashA")
        limiter.record_failure("ip1", "hashA")
        assert not limiter.is_locked_out("ip1", "hashA")  # restarted from zero
        limiter.record_failure("ip1", "hashA")
        assert limiter.is_locked_out("ip1", "hashA")

    def test_rate_limiter_success_clears_failures(self) -> None:
        limiter = AuthRateLimiter(lockout_threshold=3, lockout_duration_seconds=60.0)
        limiter.record_failure("c1", "h1")
        limiter.record_failure("c1", "h1")
        limiter.record_success("c1", "h1")
        assert not limiter.is_locked_out("c1", "h1")
        # After success, failures restart from zero
        limiter.record_failure("c1", "h1")
        limiter.record_failure("c1", "h1")
        assert not limiter.is_locked_out("c1", "h1")  # only 2 failures, threshold is 3
        limiter.record_failure("c1", "h1")
        assert limiter.is_locked_out("c1", "h1")

    def test_public_routes_not_rate_limited(self, tmp_path: Path) -> None:
        """Public routes (/, /api/v1/health, /console.js) skip auth + rate limit."""
        with ServerFixture(tmp_path) as fx:
            for _ in range(15):
                status, _, _ = http_req(fx, "GET", "/api/v1/health", token=None)
                assert status == 200


# ---------------------------------------------------------------------------
# §9 — Read timeout + concurrency bound
# ---------------------------------------------------------------------------


class TestHandlerRobustness:
    """TOTAL per-request read deadline, bounded handler concurrency,
    disconnect containment."""

    def test_handler_timeout_configured(self) -> None:
        from pqenv.server import HANDLER_READ_TIMEOUT_SECONDS, _PQSentinelHandler

        assert _PQSentinelHandler.timeout == HANDLER_READ_TIMEOUT_SECONDS
        assert 0 < HANDLER_READ_TIMEOUT_SECONDS <= 60

    def test_concurrency_cap_configured(self) -> None:
        assert 0 < MAX_CONCURRENT_HANDLERS <= 256

    def test_slowloris_read_timeout_bounded(self, tmp_path: Path) -> None:
        """A completely stalled body must be answered (408) at the TOTAL
        per-request read deadline — not pin the thread."""
        with ServerFixture(tmp_path, handler_read_deadline_seconds=2.0) as fx:
            sock = socket.create_connection(("127.0.0.1", fx.port), timeout=10)
            try:
                # Promise a large body but send nothing
                sock.sendall(
                    b"POST /api/v1/envelope/inspect HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Authorization: Bearer " + TEST_TOKEN.encode() + b"\r\n"
                    b"Content-Length: 1000000\r\n"
                    b"\r\n"
                )
                sock.settimeout(15)
                start = time.monotonic()
                data = b""
                while True:
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        break
                    if not chunk:
                        break
                    data += chunk
                    if b"\r\n\r\n" in data:
                        break
                elapsed = time.monotonic() - start
                # Server must answer 408 at the ~2s TOTAL deadline (bounded),
                # not hang forever.
                assert data, "server did not respond at all"
                assert b" 408 " in data.split(b"\r\n", 1)[0], f"expected 408, got: {data[:200]!r}"
                assert elapsed < 15, f"server did not respond within 15s (elapsed={elapsed})"
            finally:
                sock.close()

    def test_deadline_reader_unit_trickle_not_extended(self) -> None:
        """Unit: trickling bytes must NOT extend the TOTAL deadline.

        A peer sends 1 byte every 0.2s; readline() must still raise
        _DeadlineExceeded at ~the 1s deadline (a per-recv timeout would be
        reset by every byte and never fire)."""
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname(), timeout=5)
        server_side, _ = listener.accept()
        listener.close()
        stop = threading.Event()
        try:
            reader = _DeadlineReader(server_side, 1.0)

            def trickle() -> None:
                while not stop.is_set():
                    try:
                        client.sendall(b"x")
                    except OSError:
                        break
                    stop.wait(0.2)

            t = threading.Thread(target=trickle, daemon=True)
            t.start()
            start = time.monotonic()
            with pytest.raises(_DeadlineExceeded):
                reader.readline()
            elapsed = time.monotonic() - start
            stop.set()
            t.join(timeout=2.0)
            assert 0.5 <= elapsed <= 3.0, f"deadline not enforced at ~1s: elapsed={elapsed}"
        finally:
            stop.set()
            client.close()
            server_side.close()

    def test_deadline_reader_discard_bounded_unit(self) -> None:
        """Unit: discard_bounded caps bytes, leaves the rest readable, and
        respects the grace deadline when the peer sends nothing (bounded
        drain — never hangs, never unbounded)."""
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname(), timeout=5)
        server_side, _ = listener.accept()
        listener.close()
        try:
            reader = _DeadlineReader(server_side, 5.0)
            client.sendall(b"x" * 1000)
            # hard byte cap: discards at most max_bytes, leaves the rest readable
            assert reader.discard_bounded(400, 1.0) == 400
            assert reader.read(600) == b"x" * 600
            # grace deadline: peer sends nothing -> returns 0 within ~grace
            start = time.monotonic()
            assert reader.discard_bounded(1000, 0.3) == 0
            elapsed = time.monotonic() - start
            assert 0.2 <= elapsed <= 1.5, f"grace deadline not respected: {elapsed}"
            # zero/negative args are no-ops
            assert reader.discard_bounded(0, 1.0) == 0
            assert reader.discard_bounded(100, 0.0) == 0
        finally:
            client.close()
            server_side.close()

    def test_trickle_keepalive_releases_threads_and_accepts_new(self, tmp_path: Path) -> None:
        """Keep-alive trickle regression (short-fuse, cap=2 proof).

        Two UNAUTHENTICATED keep-alive connections get a public 200 and then
        trickle a partial next request. With max_concurrent_handlers=2 both
        handler slots are pinned, so a third connection is dropped. At the
        TOTAL read deadline the server must CLOSE the trickle connections
        (releasing the threads) — after which a new connection is accepted.
        A per-recv timeout would never fire (every trickled byte resets it).
        """
        with ServerFixture(
            tmp_path, handler_read_deadline_seconds=2.0, max_concurrent_handlers=2
        ) as fx:
            conns: list[socket.socket] = []
            try:
                for _ in range(2):
                    s = socket.create_connection(("127.0.0.1", fx.port), timeout=5)
                    s.sendall(
                        f"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{fx.port}\r\n\r\n".encode()
                    )
                    s.settimeout(5)
                    resp = b""
                    while b"\r\n\r\n" not in resp:
                        chunk = s.recv(65536)
                        if not chunk:
                            break
                        resp += chunk
                    assert b" 200 " in resp.split(b"\r\n", 1)[0], f"expected public 200: {resp[:120]!r}"
                    conns.append(s)

                # Both handler slots are now pinned by the keep-alive reads:
                # a third connection must be dropped (cap engaged).
                s3 = socket.create_connection(("127.0.0.1", fx.port), timeout=5)
                try:
                    s3.sendall(
                        f"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1:{fx.port}\r\n"
                        f"Connection: close\r\n\r\n".encode()
                    )
                    s3.settimeout(5)
                    dropped = False
                    try:
                        data = s3.recv(4096)
                        dropped = (data == b"")  # closed with no response
                    except OSError:
                        dropped = True
                    assert dropped, "third connection was served while both slots were pinned"
                finally:
                    s3.close()

                # Trickle on both pinned connections; the server must close
                # them at the TOTAL deadline (~2s), releasing the threads.
                deadline = time.monotonic() + 10.0
                closed = [False, False]
                while time.monotonic() < deadline and not all(closed):
                    for i, s in enumerate(conns):
                        if closed[i]:
                            continue
                        try:
                            s.sendall(b"G")
                        except OSError:
                            closed[i] = True
                            continue
                        s.setblocking(False)
                        try:
                            data = s.recv(1)
                            if data == b"":
                                closed[i] = True
                        except BlockingIOError:
                            pass
                        except OSError:
                            closed[i] = True
                        finally:
                            s.setblocking(True)
                    time.sleep(0.25)
                assert all(closed), (
                    "server did not release the trickle connections at the TOTAL deadline"
                )
            finally:
                for s in conns:
                    s.close()

            # Threads released -> a NEW connection is accepted and served.
            accepted = False
            for _ in range(20):
                try:
                    status, _, _ = http_req(fx, "GET", "/api/v1/health", token=None)
                    if status == 200:
                        accepted = True
                        break
                except OSError:
                    pass
                time.sleep(0.25)
            assert accepted, "new connections were not accepted after the deadline release"

    def test_trickle_post_body_deadline_408(self, tmp_path: Path) -> None:
        """An authenticated POST whose body is
        trickled (write side open) must be answered 408 at the TOTAL read
        deadline — the thread must not stay pinned."""
        with ServerFixture(tmp_path, handler_read_deadline_seconds=2.0) as fx:
            sock = socket.create_connection(("127.0.0.1", fx.port), timeout=5)
            try:
                sock.sendall(
                    b"POST /api/v1/envelope/inspect HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Authorization: Bearer " + TEST_TOKEN.encode() + b"\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Content-Length: 100000\r\n"
                    b"\r\n"
                    b"{"
                )
                start = time.monotonic()
                buf = b""
                while time.monotonic() - start < 10.0:
                    sock.setblocking(False)
                    try:
                        chunk = sock.recv(4096)
                        if chunk:
                            buf += chunk
                            if b"\r\n\r\n" in buf:
                                break
                        else:
                            break  # closed without an answer
                    except BlockingIOError:
                        pass
                    except OSError:
                        break
                    finally:
                        sock.setblocking(True)
                    try:
                        sock.sendall(b" ")
                    except OSError:
                        # server may have closed after answering; collect it
                        sock.settimeout(2.0)
                        try:
                            while True:
                                c = sock.recv(4096)
                                if not c:
                                    break
                                buf += c
                        except (socket.timeout, OSError):
                            pass
                        break
                    time.sleep(0.25)
                elapsed = time.monotonic() - start
                assert buf, "server never answered the trickled POST body"
                assert b" 408 " in buf.split(b"\r\n", 1)[0], f"expected 408, got: {buf[:200]!r}"
                assert elapsed < 10.0, f"answer took too long: {elapsed}"
            finally:
                sock.close()

            # and the server still accepts new connections afterwards
            status, _, _ = http_req(fx, "GET", "/api/v1/health", token=None)
            assert status == 200

    def test_client_disconnect_no_traceback_storm(self, tmp_path: Path) -> None:
        """Client disconnecting mid-request must not crash the server."""
        with ServerFixture(tmp_path) as fx:
            # Connect and immediately disconnect without sending anything
            for _ in range(5):
                s = socket.create_connection(("127.0.0.1", fx.port), timeout=2)
                s.close()
            # Server must still be responsive
            status, _, _ = http_req(fx, "GET", "/api/v1/health", token=None)
            assert status == 200


# ---------------------------------------------------------------------------
# §10 — CSP + console
# ---------------------------------------------------------------------------


class TestCspAndConsole:
    """CSP script-src 'self' (no unsafe-inline); external /console.js; escaping."""

    def test_csp_no_unsafe_inline_script(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, headers, _ = http_req(fx, "GET", "/", token=None)
            assert status == 200
            csp = headers.get("content-security-policy", "")
            assert "script-src 'self'" in csp, f"CSP missing script-src 'self': {csp}"
            # script-src must NOT contain 'unsafe-inline'
            script_directive = ""
            for part in csp.split(";"):
                part = part.strip()
                if part.startswith("script-src"):
                    script_directive = part
                    break
            assert "unsafe-inline" not in script_directive, (
                f"script-src still allows unsafe-inline: {script_directive}"
            )
            assert "default-src 'none'" in csp

    def test_console_js_route_serves_javascript(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, headers, body = http_req(fx, "GET", CONSOLE_JS_ROUTE, token=None)
            assert status == 200
            assert "javascript" in headers.get("content-type", "")
            assert len(body) > 1000  # substantial JS
            # No private key field names in the JS
            body_lower = body.lower()
            assert b"seed_pq" not in body_lower
            assert b"sk_cl" not in body_lower
            assert b"signing_private" not in body_lower
            assert b"encryption_private" not in body_lower
            assert b"admin_key" not in body_lower or b"admin_key_id" in body_lower

    def test_console_html_has_no_inline_script(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, _, body = http_req(fx, "GET", "/", token=None)
            assert status == 200
            html_text = body.decode("utf-8")
            # The only <script> tag must be the external /console.js reference
            import re as _re

            script_tags = _re.findall(r"<script[^>]*>", html_text)
            assert len(script_tags) == 1, f"expected 1 script tag, got {script_tags}"
            assert 'src="/console.js"' in script_tags[0], (
                f"script tag is not external /console.js: {script_tags[0]}"
            )
            # No inline script content between <script> and </script>
            inline = _re.findall(r"<script(?![^>]*src)[^>]*>.+?</script>", html_text, _re.DOTALL)
            assert not inline, "inline script block found"

    def test_render_console_html_escapes_banner(self) -> None:
        html_doc = render_console_html(banner_note='<img src=x onerror="alert(1)">')
        assert "<img" not in html_doc
        assert "&lt;img" in html_doc

    def test_render_console_js_public(self) -> None:
        js = render_console_js()
        assert len(js) > 1000
        assert "esc(" in js  # escaping helper present

    def test_console_js_no_private_key_handling(self) -> None:
        """The console JS must not contain private-key field handling."""
        js = render_console_js().lower()
        # These field names must not appear as input handlers
        assert "env-sender-priv" not in js
        assert "env-recip-priv" not in js
        assert "ks-admin-key" not in js
        # The killswitch must not parse admin key JSON
        assert "parsejsonfield" not in js or "admin" not in js.split("parsejsonfield")[0][-200:]

    def test_security_headers_present(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            status, headers, _ = http_req(fx, "GET", "/", token=None)
            assert status == 200
            assert headers.get("x-frame-options") == "DENY"
            assert headers.get("x-content-type-options") == "nosniff"
            assert headers.get("cache-control") == "no-store"

    def test_console_escapes_dynamic_values(self) -> None:
        """The esc() function in console JS neutralizes HTML injection."""
        js = render_console_js()
        # Verify the esc function definition exists and covers the key chars
        assert ".replace(/&/g" in js
        assert ".replace(/</g" in js
        assert ".replace(/>/g" in js
        assert ".replace(/\"/g" in js


# ---------------------------------------------------------------------------
# §11 — End-to-end secure flow (integration)
# ---------------------------------------------------------------------------


class TestSecureEndToEnd:
    """Full secure flow: keygen -> provision -> seal -> open -> admit -> killswitch."""

    def test_full_secure_flow(self, tmp_path: Path) -> None:
        with ServerFixture(tmp_path) as fx:
            # 1. Admin keygen (server-held keys)
            key_ids = provision_route(fx, route_id="route-e2e")

            # 2. Seal (store policy, server-held keys)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/seal",
                body={
                    "route_id": "route-e2e",
                    "sender_key_id": key_ids["sender_key_id"],
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "plaintext": "e2e secret payload",
                },
            )
            assert status == 200, f"seal: {status} {body!r}"
            env_b64 = json.loads(body)["envelope_b64"]

            # 3. Open (store policy + expected_context)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/open",
                body={
                    "route_id": "route-e2e",
                    "envelope_b64": env_b64,
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "sender_key_id": key_ids["sender_key_id"],
                },
            )
            assert status == 200, f"open: {status} {body!r}"
            assert json.loads(body)["plaintext_utf8"] == "e2e secret payload"

            # 4. Admit (store-enforced policy)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/admit",
                body={
                    "route_id": "route-e2e",
                    "envelope_b64": env_b64,
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "sender_key_id": key_ids["sender_key_id"],
                },
            )
            assert status == 200, f"admit: {status} {body!r}"
            admit_data = json.loads(body)
            assert admit_data["outcome"] == "ACCEPTED"
            # D3: msg_id_hex is the full 64-hex header_hash
            assert len(admit_data["msg_id_hex"]) == 64

            # 5. Replay same envelope -> DUPLICATE (dedup on header_hash)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/admit",
                body={
                    "route_id": "route-e2e",
                    "envelope_b64": env_b64,
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "sender_key_id": key_ids["sender_key_id"],
                },
            )
            assert status == 200
            assert json.loads(body)["outcome"] == "DUPLICATE"

            # 6. Killswitch (server-sign mode, registry admin key)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/policy/killswitch",
                body={
                    "route_id": "route-e2e",
                    "retire_suite": "0x0001",
                    "reason": "e2e test retirement",
                },
                admin_token=fx.admin_token,
            )
            assert status == 200, f"killswitch: {status} {body!r}"

            # 7. After killswitch, seal under retired suite must fail (store policy)
            status, _, body = http_req(
                fx,
                "POST",
                "/api/v1/envelope/seal",
                body={
                    "route_id": "route-e2e",
                    "sender_key_id": key_ids["sender_key_id"],
                    "recipient_key_id": key_ids["recipient_key_id"],
                    "plaintext": "should fail",
                },
            )
            assert status == 403, f"expected 403 after retirement, got {status}: {body!r}"

    def test_queue_demo_preserved(self, tmp_path: Path) -> None:
        """Preserved call shape: run_adversarial_queue_demo() + to_dict() call shape."""
        with ServerFixture(tmp_path) as fx:
            status, _, body = http_req(fx, "POST", "/api/v1/queue/demo", body={})
            assert status == 200, f"queue demo: {status} {body!r}"
            data = json.loads(body)
            assert "invariants_verified" in data


