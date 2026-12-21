# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the HTTP daemon, console, CLI and packaging.

All servers bind 127.0.0.1 (or ::1) on ephemeral ports with freshly generated
SYNTHETIC tokens; every server is shut down. No Docker, no external network,
no real credentials.
"""

from __future__ import annotations

import http.client
import json
import re
import secrets
import socket
import sys
import time
from pathlib import Path
from typing import Any

import pytest

import pqenv.console as console_module
import pqenv.server as server_module
from pqenv.cli import main as cli_main
from pqenv.console import render_console_html, render_console_js
from pqenv.errors import KeystoreError
from pqenv.server import (
    ADMIN_TOKEN_HEADER,
    MAX_REQUEST_BODY_BYTES,
    PQSentinelServer,
    _map_exception,
    create_server,
)

# Names added during hardening are looked up at call time (not at import time)
# so that a run against an older revision reports one failure per test instead
# of a single collection error.
CONSOLE_CSS_ROUTE = "/console.css"

BEARER = "test-bearer-" + secrets.token_urlsafe(32)
ADMIN = "test-admin-" + secrets.token_urlsafe(32)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


class _Srv:
    """Loopback test server with guaranteed shutdown."""

    def __init__(self, tmp_path: Path, **kwargs: Any) -> None:
        scan_root = tmp_path / "scan_root"
        scan_root.mkdir(parents=True, exist_ok=True)
        (scan_root / "nginx.conf").write_text(
            "ssl_protocols TLSv1 TLSv1.2;\nssl_ciphers DES-CBC3-SHA:MD5;\n", encoding="utf-8"
        )
        self.scan_root = scan_root
        opts: dict[str, Any] = {"token": BEARER, "admin_token": ADMIN}
        opts.update(kwargs)
        host = str(opts.pop("host", "127.0.0.1"))
        self.server: PQSentinelServer = create_server(
            host, 0, data_dir=tmp_path / "data", scan_root=scan_root, **opts
        )
        self.host = host
        self.port = int(self.server.server_address[1])
        self.server.start_background()

    def __enter__(self) -> _Srv:
        return self

    def __exit__(self, *exc: object) -> None:
        try:
            self.server.shutdown()
        finally:
            self.server.server_close()


def _req(
    srv: _Srv,
    method: str,
    path: str,
    *,
    body: Any = None,
    raw_body: bytes | None = None,
    token: str | None = BEARER,
    admin: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(srv.host, srv.port, timeout=15)
    hdrs: dict[str, str] = {}
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    if admin is not None:
        hdrs[ADMIN_TOKEN_HEADER] = admin
    if headers:
        hdrs.update(headers)
    payload: bytes | None = raw_body
    if payload is None and body is not None:
        payload = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    try:
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
    finally:
        conn.close()


def _raw(srv: _Srv, data: bytes, *, timeout: float = 5.0) -> bytes:
    """Send raw bytes, half-close nothing, read until EOF/timeout."""
    with socket.create_connection((srv.host, srv.port), timeout=timeout) as sock:
        sock.sendall(data)
        chunks: list[bytes] = []
        while True:
            try:
                chunk = sock.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)


def _status_lines(raw: bytes) -> list[bytes]:
    return re.findall(rb"HTTP/1\.[01] \d{3}[^\r\n]*", raw)


def _headers_of(raw: bytes) -> dict[str, str]:
    head = raw.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]
    out: dict[str, str] = {}
    for line in head:
        k, _, v = line.partition(b":")
        out[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()
    return out


def _host(srv: _Srv) -> bytes:
    return f"Host: 127.0.0.1:{srv.port}\r\n".encode("ascii")


def _provision(srv: _Srv, route_id: str = "test-route") -> dict[str, Any]:
    st, _, raw = _req(srv, "POST", "/api/v1/envelope/keygen", body={"suite": 1}, admin=ADMIN)
    assert st == 200, raw
    kg = json.loads(raw)
    st, _, raw = _req(
        srv,
        "POST",
        "/api/v1/routes/provision",
        body={
            "route_id": route_id,
            "sender_key_id": kg["signing_key_id"],
            "recipient_key_id": kg["encryption_key_id"],
            "admin_key_id": kg["admin_key_id"],
            "expected_context": "orders/lab",
        },
        admin=ADMIN,
    )
    assert st == 201, raw
    return dict(kg)


# ---------------------------------------------------------------------------
# GET with a body / Transfer-Encoding: exactly one response, then close
# ---------------------------------------------------------------------------


def test_get_with_content_length_body_rejected_single_response(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        smuggled = b"GET /api/v1/health HTTP/1.1\r\n" + _host(srv) + b"\r\n"
        req = (
            b"GET /api/v1/health HTTP/1.1\r\n"
            + _host(srv)
            + f"Content-Length: {len(smuggled)}\r\n\r\n".encode("ascii")
            + smuggled
        )
        raw = _raw(srv, req)
        lines = _status_lines(raw)
        assert len(lines) == 1, f"desync: {lines!r}"
        assert b" 400 " in lines[0]
        assert _headers_of(raw).get("connection", "").lower() == "close"


def test_get_with_transfer_encoding_rejected_single_response(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        smuggled = b"GET /api/v1/health HTTP/1.1\r\n" + _host(srv) + b"\r\n"
        chunk = f"{len(smuggled):x}\r\n".encode("ascii") + smuggled + b"\r\n0\r\n\r\n"
        req = (
            b"GET /api/v1/health HTTP/1.1\r\n"
            + _host(srv)
            + b"Transfer-Encoding: chunked\r\n\r\n"
            + chunk
        )
        raw = _raw(srv, req)
        lines = _status_lines(raw)
        assert len(lines) == 1, f"desync: {lines!r}"
        assert b" 400 " in lines[0]


def test_get_with_content_length_zero_allowed(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        raw = _raw(
            srv,
            b"GET /api/v1/health HTTP/1.1\r\n" + _host(srv) + b"Content-Length: 0\r\nConnection: close\r\n\r\n",
        )
        assert b" 200 " in _status_lines(raw)[0]


# ---------------------------------------------------------------------------
# Duplicate / conflicting credential headers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "auth_headers",
    [
        [f"Authorization: Bearer {BEARER}", "Authorization: Bearer wrong-value"],
        ["Authorization: Bearer wrong-value", f"Authorization: Bearer {BEARER}"],
        [f"X-PQEnv-Token: {BEARER}", "X-PQEnv-Token: other"],
        [f"Authorization: Bearer {BEARER}", "X-PQEnv-Token: different-value"],
    ],
)
def test_duplicate_or_conflicting_credentials_rejected(
    tmp_path: Path, auth_headers: list[str]
) -> None:
    with _Srv(tmp_path) as srv:
        hdr = "".join(f"{h}\r\n" for h in auth_headers).encode("ascii")
        raw = _raw(
            srv,
            b"GET /api/v1/routes HTTP/1.1\r\n" + _host(srv) + hdr + b"Connection: close\r\n\r\n",
        )
        assert b" 400 " in _status_lines(raw)[0], raw[:300]


def test_duplicate_admin_token_header_rejected(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        raw = _raw(
            srv,
            b"POST /api/v1/admin/keys HTTP/1.1\r\n"
            + _host(srv)
            + f"Authorization: Bearer {BEARER}\r\n".encode("ascii")
            + f"{ADMIN_TOKEN_HEADER}: {ADMIN}\r\n".encode("ascii")
            + f"{ADMIN_TOKEN_HEADER}: wrong\r\n".encode("ascii")
            + b"Content-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        assert b" 400 " in _status_lines(raw)[0], raw[:300]


def test_same_value_in_both_credential_headers_allowed(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        st, _, _ = _req(srv, "GET", "/api/v1/routes", headers={"X-PQEnv-Token": BEARER})
        assert st == 200


# ---------------------------------------------------------------------------
# Token strength floor; admin token != bearer token
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"token": "x"},
        {"token": "short-token-123"},
        {"token": "a" * 64},  # long but trivially low diversity
        {"token": "ab" * 40},
        {"token": BEARER + "\x00"},
        {"token": BEARER[:20] + " " + BEARER[20:]},
        {"token": BEARER, "admin_token": "x"},
        {"token": BEARER, "admin_token": BEARER},
        {"token": BEARER, "admin_token": "  " + BEARER + "  "},
    ],
)
def test_create_server_rejects_weak_or_shared_tokens(tmp_path: Path, kwargs: dict[str, Any]) -> None:
    (tmp_path / "scan").mkdir()
    with pytest.raises(ValueError) as excinfo:
        create_server(
            "127.0.0.1", 0, data_dir=tmp_path / "data", scan_root=tmp_path / "scan", **kwargs
        )
    # the error must never echo the secret value
    assert BEARER not in str(excinfo.value)
    # validation happens BEFORE any state is created on disk
    assert not (tmp_path / "data").exists()


def test_create_server_accepts_generated_and_strong_tokens(tmp_path: Path) -> None:
    min_len = int(server_module.MIN_TOKEN_LENGTH)
    assert min_len >= 32
    with _Srv(tmp_path, token=None, admin_token=None) as srv:
        assert len(srv.server.token) >= min_len
    with _Srv(tmp_path / "b") as srv:
        assert srv.server.token == BEARER


def test_cli_serve_weak_token_file_exit_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PQSENTINEL_TOKEN", raising=False)
    monkeypatch.delenv("PQSENTINEL_ADMIN_TOKEN", raising=False)
    # Safety net: if the weak token were ever accepted again, the CLI would
    # block in serve_forever(); make that path return at once instead (the
    # test then fails on rc == 0 rather than hanging the suite).
    real_serve = server_module.PQSentinelServer.serve_forever

    def _no_serve(self: PQSentinelServer, poll_interval: float = 0.5) -> None:
        setattr(self, "_BaseServer__shutdown_request", True)
        real_serve(self, 0.01)

    monkeypatch.setattr(server_module.PQSentinelServer, "serve_forever", _no_serve)
    weak = tmp_path / "weak.txt"
    weak.write_text("changeme\n", encoding="utf-8")
    rc = cli_main(
        ["serve", "--data-dir", str(tmp_path / "d"), "--port", "0", "--token-file", str(weak)]
    )
    out, err = capsys.readouterr()
    assert rc == 1
    assert "token" in err.lower()
    assert "changeme" not in err and "changeme" not in out
    assert "Traceback" not in err


# ---------------------------------------------------------------------------
# Admin-token guessing throttled (oracle-free); optional strict lockout
# ---------------------------------------------------------------------------


def test_admin_token_guessing_rate_limited_without_oracle(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        statuses = [
            _req(srv, "POST", "/api/v1/admin/keys", body={}, admin=f"guess-{i}")[0]
            for i in range(10)
        ]
        assert statuses[:9] == [403] * 9, statuses
        assert statuses[9] == 429, statuses
        # During the admin lockout the CORRECT admin token is refused too
        # (no 200-vs-429 oracle for guesses).
        st, hdrs, _ = _req(srv, "POST", "/api/v1/admin/keys", body={}, admin=ADMIN)
        assert st == 429
        assert "retry-after" in hdrs
        # The bearer tier is unaffected: non-admin routes keep working.
        assert _req(srv, "GET", "/api/v1/routes")[0] == 200


def test_missing_admin_token_is_not_counted_as_a_guess(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        for _ in range(12):
            assert _req(srv, "POST", "/api/v1/admin/keys", body={})[0] == 403
        assert _req(srv, "POST", "/api/v1/admin/keys", body={}, admin=ADMIN)[0] == 200


def test_strict_auth_lockout_refuses_correct_bearer_during_lockout(tmp_path: Path) -> None:
    with _Srv(tmp_path, strict_auth_lockout=True) as srv:
        statuses = [
            _req(srv, "GET", "/api/v1/routes", token=f"rotating-{i}")[0] for i in range(10)
        ]
        assert statuses == [401] * 9 + [429], statuses
        # Strict mode: no success oracle during the aggregate lockout.
        assert _req(srv, "GET", "/api/v1/routes")[0] == 429


# ---------------------------------------------------------------------------
# Unauthenticated failures cannot exhaust / displace the audit trail
# ---------------------------------------------------------------------------


def test_unauth_flood_writes_bounded_audit_rows_and_admin_events_survive(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        for i in range(80):
            _req(srv, "GET", "/api/v1/routes", token=f"flood-{i}")
        sec_events = srv.server.audit.list_events(route_id="_http_security", limit=1000)
        auth_rows = [e for e in sec_events if e.action == "HTTP_AUTH"]
        lockout_rows = [e for e in sec_events if e.action == "AUTH_LOCKOUT"]
        assert len(auth_rows) <= 2, f"unauthenticated failures logged per request: {len(auth_rows)}"
        assert len(lockout_rows) <= 2, f"lockout transitions not bounded: {len(lockout_rows)}"
        # Admin actions are written to a separate route that auth noise cannot reach.
        _req(srv, "POST", "/api/v1/envelope/keygen", body={"suite": 1}, admin=ADMIN)
        admin_events = srv.server.audit.list_events(route_id="_http_admin", limit=100)
        assert [e.action for e in admin_events].count("KEYGEN") == 1
        assert srv.server.audit.verify_chain(raise_on_error=False).valid


def test_reserved_audit_route_ids_cannot_be_provisioned(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        st, _, raw = _req(srv, "POST", "/api/v1/envelope/keygen", body={"suite": 1}, admin=ADMIN)
        kg = json.loads(raw)
        for rid in ("_http_admin", "_http_security", "_HTTP_x"):
            st, _, raw = _req(
                srv,
                "POST",
                "/api/v1/routes/provision",
                body={
                    "route_id": rid,
                    "sender_key_id": kg["signing_key_id"],
                    "recipient_key_id": kg["encryption_key_id"],
                    "admin_key_id": kg["admin_key_id"],
                    "expected_context": "c",
                },
                admin=ADMIN,
            )
            assert st == 400, (rid, raw)


# ---------------------------------------------------------------------------
# Stdlib error pages replaced by JSON + security headers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("method", ["PUT", "DELETE", "OPTIONS", "PATCH", "TRACE"])
def test_unsupported_method_json_with_security_headers(tmp_path: Path, method: str) -> None:
    with _Srv(tmp_path) as srv:
        st, hdrs, raw = _req(srv, method, "/api/v1/health", token=None)
        assert st == 501
        assert hdrs.get("content-type", "").startswith("application/json")
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("connection", "").lower() == "close"
        assert json.loads(raw)["error_type"] == "NotImplemented"


def test_head_request_json_headers_no_body(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        raw = _raw(srv, b"HEAD / HTTP/1.1\r\n" + _host(srv) + b"\r\n")
        assert b" 501 " in _status_lines(raw)[0]
        hdrs = _headers_of(raw)
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert raw.split(b"\r\n\r\n", 1)[1] == b""


def test_malformed_request_line_json_error(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        raw = _raw(srv, b"GARBAGE\r\n\r\n")
        assert b" 400 " in _status_lines(raw)[0]
        hdrs = _headers_of(raw)
        assert hdrs.get("content-type", "").startswith("application/json")
        assert hdrs.get("x-content-type-options") == "nosniff"


# ---------------------------------------------------------------------------
# POST to public (GET-only) routes: 405 before any body processing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/api/v1/health", "/console.js", "/console.css"])
def test_post_to_public_route_405_without_reading_body(tmp_path: Path, path: str) -> None:
    with _Srv(tmp_path) as srv:
        st, hdrs, raw = _req(srv, "POST", path, body={"seed": "x"}, token=None)
        assert st == 405, raw
        assert hdrs.get("allow") == "GET"
        assert json.loads(raw)["error_type"] == "MethodNotAllowed"


# ---------------------------------------------------------------------------
# Early rejections with a body in flight are readable (no reset race)
# ---------------------------------------------------------------------------


def _post_large(srv: _Srv, token: str | None, size: int) -> int:
    body = b"{" + b" " * (size - 2) + b"}"
    conn = http.client.HTTPConnection(srv.host, srv.port, timeout=15)
    try:
        conn.putrequest("POST", "/api/v1/queue/demo")
        if token is not None:
            conn.putheader("Authorization", f"Bearer {token}")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        time.sleep(0.05)
        resp = conn.getresponse()
        resp.read()
        assert resp.getheader("Connection", "").lower() == "close"
        return int(resp.status)
    finally:
        conn.close()


def test_unauthenticated_large_body_client_receives_401(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        for i in range(3):
            assert _post_large(srv, f"wrong-{i}", 900_000) == 401


def test_oversize_body_413_repeatable(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        for _ in range(3):
            assert _post_large(srv, BEARER, MAX_REQUEST_BODY_BYTES + 17) == 413


# ---------------------------------------------------------------------------
# Header deadline shorter than the TOTAL request deadline
# ---------------------------------------------------------------------------


def test_header_deadline_shorter_than_body_deadline(tmp_path: Path) -> None:
    with _Srv(
        tmp_path, handler_read_deadline_seconds=3.0, header_read_deadline_seconds=0.5
    ) as srv:
        # stalled request line/headers: closed at the short header deadline
        with socket.create_connection((srv.host, srv.port), timeout=10) as sock:
            sock.sendall(b"GET /api/v1/health HTTP/1.1\r\nHo")
            start = time.monotonic()
            try:
                data = sock.recv(4096)
            except OSError:
                data = b""
            elapsed = time.monotonic() - start
            assert b" 200 " not in data
            assert elapsed < 2.0, f"header deadline not enforced: {elapsed:.2f}s"
        # stalled body: answered 408 at the TOTAL deadline, not the header one
        with socket.create_connection((srv.host, srv.port), timeout=10) as sock:
            start = time.monotonic()
            sock.sendall(
                b"POST /api/v1/envelope/inspect HTTP/1.1\r\n"
                + _host(srv)
                + f"Authorization: Bearer {BEARER}\r\n".encode("ascii")
                + b"Content-Length: 100\r\n\r\n{"
            )
            data = sock.recv(4096)
            elapsed = time.monotonic() - start
            assert b" 408 " in data.split(b"\r\n", 1)[0], data[:200]
            assert 1.5 <= elapsed < 8.0, f"body phase used the wrong deadline: {elapsed:.2f}s"


def test_header_deadline_validation(tmp_path: Path) -> None:
    (tmp_path / "s").mkdir()
    with pytest.raises(ValueError):
        create_server(
            "127.0.0.1",
            0,
            data_dir=tmp_path / "d",
            scan_root=tmp_path / "s",
            token=BEARER,
            handler_read_deadline_seconds=2.0,
            header_read_deadline_seconds=5.0,
        )


# ---------------------------------------------------------------------------
# Console CSP: list-keys method, admin header scope, no inline style
# ---------------------------------------------------------------------------


def test_console_list_keys_uses_post_and_admin_header_scoped() -> None:
    js = render_console_js()
    m = re.search(r'apiFetch\("/api/v1/admin/keys",\s*\{\s*method:\s*"POST"', js)
    assert m, "List keys must call POST /api/v1/admin/keys"
    # admin header only for admin routes, never unconditionally
    assert "ADMIN_PATHS" in js
    assert re.search(r"if \(ADMIN_PATHS\.has\(path\)\)", js)
    # only one credential header is sent
    assert "X-PQEnv-Token" not in js


def test_console_has_no_inline_styles() -> None:
    html_doc = render_console_html()
    js = render_console_js()
    assert "<style" not in html_doc
    assert "style=" not in html_doc
    assert "style=" not in js
    assert ".style." not in js
    assert console_module.CONSOLE_CSS_ROUTE == CONSOLE_CSS_ROUTE
    assert f'href="{CONSOLE_CSS_ROUTE}"' in html_doc
    assert "--bg:" in console_module.render_console_css()


def test_csp_has_no_unsafe_inline_and_css_route_served(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        st, hdrs, _ = _req(srv, "GET", "/", token=None)
        assert st == 200
        csp = hdrs["content-security-policy"]
        assert "unsafe-inline" not in csp
        assert "style-src 'self'" in csp
        st, hdrs, body = _req(srv, "GET", CONSOLE_CSS_ROUTE, token=None)
        assert st == 200
        assert hdrs["content-type"].startswith("text/css")
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert b"--bg:" in body


def test_console_admin_keys_list_works_live(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        st, _, raw = _req(srv, "POST", "/api/v1/admin/keys", raw_body=b"{}", admin=ADMIN,
                          headers={"Content-Type": "application/json"})
        assert st == 200
        assert "keys" in json.loads(raw)


# ---------------------------------------------------------------------------
# Error messages: no absolute paths / control chars / unbounded echoes
# ---------------------------------------------------------------------------


def test_client_safe_message_redacts_paths() -> None:
    msg = server_module._client_safe_message(
        "cannot open C:\\Users\\alice\\secret\\vault.pqk and \\\\srv\\share\\x and "
        "/home/user/.ssh/id and /var/lib/pq/x.db\x00\r\n" + "A" * 5000
    )
    assert "C:\\Users" not in msg
    assert "\\\\srv" not in msg
    assert "/home/user" not in msg and "/var/lib" not in msg
    assert "\x00" not in msg and "\r" not in msg and "\n" not in msg
    assert len(msg) <= 300


def test_map_exception_typed_errors_are_sanitized() -> None:
    _, msg, etype = _map_exception(KeystoreError("vault at D:\\keys\\admin.pqk is corrupt"))
    assert "D:\\keys" not in msg
    assert etype == "KeystoreError"


def test_unknown_endpoint_echo_is_bounded(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        st, _, raw = _req(srv, "GET", "/api/v1/" + "z" * 4000)
        assert st == 404
        assert len(json.loads(raw)["error"]) <= 300


# ---------------------------------------------------------------------------
# Absolute scan paths are returned by design (not changed);
# scanner finding IDs pass through the HTTP layer unfiltered
# ---------------------------------------------------------------------------


def test_scan_response_passes_scanner_finding_ids_unfiltered(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        (srv.scan_root / "empty").mkdir()
        st, _, raw = _req(
            srv, "POST", "/api/v1/posture/scan", body={"target": "empty", "profile": "nsa-pp-26-4956"}
        )
        assert st == 200, raw
        ids = {f["finding_id"] for f in json.loads(raw)["report"]["findings"]}
        assert "SCAN-NOTHING-INSPECTED" in ids
        st, _, raw = _req(
            srv, "POST", "/api/v1/posture/scan", body={"target": ".", "profile": "nsa-pp-26-4956"}
        )
        assert st == 200
        assert len(json.loads(raw)["report"]["findings"]) >= 1


# ---------------------------------------------------------------------------
# Typed string fields: null / non-string values rejected (no "None")
# ---------------------------------------------------------------------------


def test_provision_null_route_id_rejected(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        st, _, raw = _req(srv, "POST", "/api/v1/envelope/keygen", body={"suite": 1}, admin=ADMIN)
        kg = json.loads(raw)
        base = {
            "sender_key_id": kg["signing_key_id"],
            "recipient_key_id": kg["encryption_key_id"],
            "admin_key_id": kg["admin_key_id"],
        }
        for bad in (
            {"route_id": None, "expected_context": "c"},
            {"route_id": 5, "expected_context": "c"},
            {"route_id": "ok-route", "expected_context": None},
            {"route_id": "ok-route", "expected_context": ["x"]},
        ):
            st, _, raw = _req(
                srv, "POST", "/api/v1/routes/provision", body={**base, **bad}, admin=ADMIN
            )
            assert st == 400, (bad, raw)
        st, _, raw = _req(srv, "GET", "/api/v1/routes")
        assert json.loads(raw)["routes"] == []


@pytest.mark.parametrize("path", ["/api/v1/routes/suspend", "/api/v1/routes/resume"])
def test_suspend_resume_non_string_route_id_rejected(tmp_path: Path, path: str) -> None:
    with _Srv(tmp_path) as srv:
        _provision(srv)
        st, _, raw = _req(srv, "POST", path, body={"route_id": ["test-route"]}, admin=ADMIN)
        assert st == 400, raw
        st, _, raw = _req(srv, "POST", path, body={"route_id": "test-route", "reason": 7}, admin=ADMIN)
        assert st == 400, raw


def test_scan_profile_must_be_string(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        st, _, _ = _req(srv, "POST", "/api/v1/posture/scan", body={"target": ".", "profile": None})
        assert st == 400


# ---------------------------------------------------------------------------
# TLS probe capacity is a 503, not an "authentication failure" 429
# ---------------------------------------------------------------------------


def test_tls_probe_busy_is_503_not_auth_429(tmp_path: Path) -> None:
    with _Srv(tmp_path, tls_allowlist=["127.0.0.1:9"], allow_private_tls=True) as srv:
        sem = srv.server._tls_probe_semaphore
        held = 0
        while sem.acquire(blocking=False):
            held += 1
        try:
            st, hdrs, raw = _req(
                srv, "POST", "/api/v1/tls/probe", body={"host": "127.0.0.1", "port": 9}
            )
        finally:
            for _ in range(held):
                sem.release()
        assert st == 503, raw
        assert "retry-after" in hdrs
        assert json.loads(raw)["error_type"] == "ServiceBusy"


# ---------------------------------------------------------------------------
# Exclusive bind on Windows; IPv6 loopback bind
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="SO_EXCLUSIVEADDRUSE is Windows-only")
def test_windows_exclusive_bind_prevents_cobind(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with pytest.raises(OSError):
                s.bind(("127.0.0.1", srv.port))
        finally:
            s.close()


def _ipv6_loopback_available() -> bool:
    if not socket.has_ipv6:
        return False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _ipv6_loopback_available(), reason="IPv6 loopback unavailable")
def test_ipv6_loopback_bind_serves_health(tmp_path: Path) -> None:
    with _Srv(tmp_path, host="::1") as srv:
        conn = http.client.HTTPConnection("::1", srv.port, timeout=10)
        try:
            conn.request("GET", "/api/v1/health")
            resp = conn.getresponse()
            resp.read()
            assert resp.status == 200
        finally:
            conn.close()
        assert srv.server.url.startswith("http://[::1]:")


# ---------------------------------------------------------------------------
# CLI — BOM-safe token files, non-loopback warning, actionable scan_root errors
# ---------------------------------------------------------------------------


class _FakeSrv:
    url = "http://127.0.0.1:0"
    data_dir = Path("fake-data")
    scan_root = Path("fake-scan")
    token = "generated-token-not-used"

    def serve_forever(self) -> None:
        return None

    def shutdown(self) -> None:
        return None

    def server_close(self) -> None:
        return None


class _Capture:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def __call__(self, host: str, port: int, **kwargs: Any) -> _FakeSrv:
        self.calls.append({"host": host, "port": port, **kwargs})
        return _FakeSrv()


@pytest.fixture()
def capture(monkeypatch: pytest.MonkeyPatch) -> _Capture:
    cap = _Capture()
    monkeypatch.setattr(server_module, "create_server", cap)
    monkeypatch.delenv("PQSENTINEL_TOKEN", raising=False)
    monkeypatch.delenv("PQSENTINEL_ADMIN_TOKEN", raising=False)
    return cap


def test_cli_token_file_with_utf8_bom_is_stripped(
    tmp_path: Path, capture: _Capture, capsys: pytest.CaptureFixture[str]
) -> None:
    tok = tmp_path / "tok.txt"
    tok.write_bytes(b"\xef\xbb\xbf" + BEARER.encode("ascii") + b"\r\n")
    adm = tmp_path / "adm.txt"
    adm.write_bytes(b"\xef\xbb\xbf" + ADMIN.encode("ascii") + b"\n")
    rc = cli_main(
        ["serve", "--data-dir", str(tmp_path / "d"), "--token-file", str(tok),
         "--admin-token-file", str(adm)]
    )
    capsys.readouterr()
    assert rc == 0
    assert capture.calls[0]["token"] == BEARER
    assert capture.calls[0]["admin_token"] == ADMIN


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.10"])
def test_cli_non_loopback_bind_warns_loudly(
    tmp_path: Path, capture: _Capture, capsys: pytest.CaptureFixture[str], host: str
) -> None:
    rc = cli_main(["serve", "--data-dir", str(tmp_path / "d"), "--host", host])
    _, err = capsys.readouterr()
    assert rc == 0
    assert capture.calls[0]["host"] == host
    assert "NON-LOOPBACK" in err.upper()
    assert "plaintext" in err.lower()


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_cli_loopback_bind_no_warning(
    tmp_path: Path, capture: _Capture, capsys: pytest.CaptureFixture[str], host: str
) -> None:
    rc = cli_main(["serve", "--data-dir", str(tmp_path / "d"), "--host", host])
    _, err = capsys.readouterr()
    assert rc == 0
    assert "NON-LOOPBACK" not in err.upper()


def test_cli_strict_auth_lockout_flag_forwarded(
    tmp_path: Path, capture: _Capture, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli_main(["serve", "--data-dir", str(tmp_path / "d"), "--strict-auth-lockout"]) == 0
    capsys.readouterr()
    assert capture.calls[0]["strict_auth_lockout"] is True


def test_cli_missing_scan_root_message_actionable_and_path_free(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PQSENTINEL_TOKEN", raising=False)
    monkeypatch.delenv("PQSENTINEL_ADMIN_TOKEN", raising=False)
    missing = tmp_path / "does-not-exist"
    rc = cli_main(
        ["serve", "--data-dir", str(tmp_path / "d"), "--port", "0", "--scan-root", str(missing)]
    )
    _, err = capsys.readouterr()
    assert rc == 1
    assert "scan_root does not exist" in err
    assert str(tmp_path) not in err


# ---------------------------------------------------------------------------
# Packaging hygiene (static checks; Docker itself is not run here)
# ---------------------------------------------------------------------------

_PKG_ROOT = Path(__file__).resolve().parent.parent


def test_dockerignore_matches_nested_caches() -> None:
    lines = {
        ln.strip()
        for ln in (_PKG_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.startswith("#")
    }
    for pattern in (
        "**/__pycache__",
        "**/*.py[cod]",
        "**/.mypy_cache",
        "**/.pytest_cache",
        "**/.ruff_cache",
        "**/.hypothesis",
    ):
        assert pattern in lines, f"missing recursive ignore pattern {pattern}"


def test_dockerfile_non_root_and_no_secret_material() -> None:
    text = (_PKG_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^USER\s+pqenv\b", text, re.MULTILINE)
    assert "PQSENTINEL_TOKEN=" not in text
    assert "PQSENTINEL_ADMIN_TOKEN=" not in text


def test_version_strings_aligned() -> None:
    py = (_PKG_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', py, re.MULTILINE)
    assert m is not None
    assert m.group(1) == server_module.SERVICE_VERSION


# ---------------------------------------------------------------------------
# Invalid suite values / typed crypto errors are 400, never 500
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suite", [True, False, None, [1], {"id": 1}, "no-such-suite", "\u0661", 999999])
def test_keygen_invalid_suite_is_400(tmp_path: Path, suite: Any) -> None:
    with _Srv(tmp_path) as srv:
        st, _, raw = _req(srv, "POST", "/api/v1/envelope/keygen", body={"suite": suite}, admin=ADMIN)
        assert st == 400, raw
        assert json.loads(raw)["error_type"] == "BadRequest"


def test_killswitch_invalid_retire_suite_is_400(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        _provision(srv)
        for bad in (True, "no-such-suite", "\u0661"):
            st, _, raw = _req(
                srv,
                "POST",
                "/api/v1/policy/killswitch",
                body={"route_id": "test-route", "retire_suite": bad, "reason": "drill"},
                admin=ADMIN,
            )
            assert st == 400, (bad, raw)


def test_typed_crypto_errors_map_to_400_not_500() -> None:
    from pqenv.errors import EnvelopeFormatError, KeyValidationError

    for exc in (
        EnvelopeFormatError("context must be bytes"),
        KeyValidationError("key suite does not match the registry"),
    ):
        status, msg, etype = _map_exception(exc)
        assert status == 400
        assert etype == type(exc).__name__
        assert "Traceback" not in msg


@pytest.mark.parametrize("suite", ["true", "no-such-suite", "\u0661"])
def test_cli_keygen_invalid_suite_clean_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], suite: str
) -> None:
    rc = cli_main(["keygen", "--suite", suite, "--name", "test", "--out-dir", str(tmp_path / "keys")])
    err = capsys.readouterr().err
    assert rc == 1
    assert "pqenv error" in err
    assert "Traceback" not in err


def test_stale_temp_helper_exported_report_only(tmp_path: Path) -> None:
    import pqenv

    assert "find_stale_secret_temp_files" in pqenv.__all__
    stale = tmp_path / ".secret.json.tmp.abc.pqktmp"
    stale.write_bytes(b"x")
    found = pqenv.find_stale_secret_temp_files(tmp_path)
    assert found == [stale]
    assert stale.exists()  # never deletes
    assert "render_console_css" in pqenv.__all__ and "CONSOLE_CSS_ROUTE" in pqenv.__all__


def test_cli_stream_open_help_mentions_user_only_dacl(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["stream-open", "--help"])
    assert exc_info.value.code == 0
    # argparse's textwrap may break lines after a hyphen ("user-\n only").
    out = re.sub(r"-\s+", "-", " ".join(capsys.readouterr().out.split()))
    assert "user-only DACL" in out


# ---------------------------------------------------------------------------
# Admit rejections before envelope authentication are generic
# ---------------------------------------------------------------------------


def _seal_for(srv: _Srv, kg: dict[str, Any], route_id: str) -> str:
    st, _, raw = _req(
        srv,
        "POST",
        "/api/v1/envelope/seal",
        body={
            "route_id": route_id,
            "sender_key_id": kg["signing_key_id"],
            "recipient_key_id": kg["encryption_key_id"],
            "plaintext_b64": "c3ludGhldGlj",
        },
    )
    assert st == 200, raw
    return str(json.loads(raw)["envelope_b64"])


def test_admit_preauth_rejections_are_generic_and_audit_seq_null(tmp_path: Path) -> None:
    with _Srv(tmp_path) as srv:
        kg = _provision(srv, "test-route")
        st, _, raw = _req(
            srv,
            "POST",
            "/api/v1/routes/provision",
            body={
                "route_id": "test-other",
                "sender_key_id": kg["signing_key_id"],
                "recipient_key_id": kg["encryption_key_id"],
                "admin_key_id": kg["admin_key_id"],
                "expected_context": "orders/other",
            },
            admin=ADMIN,
        )
        assert st == 201, raw
        env_other = _seal_for(srv, kg, "test-other")
        admit = {
            "route_id": "test-route",
            "sender_key_id": kg["signing_key_id"],
            "recipient_key_id": kg["encryption_key_id"],
            "envelope_b64": env_other,
        }
        # wrong context for this route -> rejected before authentication
        st, _, raw = _req(srv, "POST", "/api/v1/admit", body=admit)
        assert st == 200, raw
        res = json.loads(raw)
        assert res["outcome"] == "INVALID"
        assert res["audit_seq"] is None
        assert res["reason"] == server_module.PREAUTH_REJECTION_REASON
        assert res["epoch"] is None and res["suite_id"] is None
        assert "CONTEXT" not in raw.decode("utf-8").upper()
        # early SUSPENDED is also counter-only -> generic
        st, _, _ = _req(
            srv, "POST", "/api/v1/routes/suspend", body={"route_id": "test-route", "reason": "drill"}, admin=ADMIN
        )
        assert st == 200
        st, _, raw = _req(srv, "POST", "/api/v1/admit", body=admit)
        res = json.loads(raw)
        assert st == 200 and res["outcome"] == "SUSPENDED"
        assert res["audit_seq"] is None and res["epoch"] is None
        # an authenticated success keeps full detail
        good = dict(admit, route_id="test-other")
        st, _, raw = _req(srv, "POST", "/api/v1/admit", body=good)
        res = json.loads(raw)
        assert st == 200 and res["outcome"] == "ACCEPTED"
        assert isinstance(res["audit_seq"], int) and res["epoch"] == 1
        assert "payload_sha3" in res  # field kept by design


# ---------------------------------------------------------------------------
# audit/verify is single-flight with a short result cache
# ---------------------------------------------------------------------------


def test_audit_verify_is_cached_and_reports_age(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with _Srv(tmp_path) as srv:
        audit = srv.server.audit
        real = audit.verify_chain
        calls: list[int] = []

        def counting(*args: Any, **kwargs: Any) -> Any:
            calls.append(1)
            return real(*args, **kwargs)

        monkeypatch.setattr(audit, "verify_chain", counting)
        for _ in range(5):
            st, _, raw = _req(srv, "GET", "/api/v1/audit/verify")
            assert st == 200, raw
            chain = json.loads(raw)["chain_status"]
            assert chain["valid"] is True
            assert 0.0 <= chain["verified_age_seconds"] <= chain["max_cache_seconds"]
        assert len(calls) == 1
        assert server_module.AUDIT_VERIFY_CACHE_SECONDS <= 10.0


def test_audit_verify_cache_expires(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_module, "AUDIT_VERIFY_CACHE_SECONDS", 0.2)
    with _Srv(tmp_path) as srv:
        calls: list[int] = []
        real = srv.server.audit.verify_chain

        def counting(*args: Any, **kwargs: Any) -> Any:
            calls.append(1)
            return real(*args, **kwargs)

        monkeypatch.setattr(srv.server.audit, "verify_chain", counting)
        _req(srv, "GET", "/api/v1/audit/verify")
        time.sleep(0.35)
        _req(srv, "GET", "/api/v1/audit/verify")
        assert len(calls) == 2


# ---------------------------------------------------------------------------
# New public names exported; new errors map to 4xx
# ---------------------------------------------------------------------------


def test_governance_public_names_exported() -> None:
    import pqenv

    for name in (
        "NestedTransactionError",
        "InvalidKeyIdError",
        "UnknownSuiteError",
        "MAX_EPOCH_STEP",
        "GOVERNANCE_ACTIONS",
    ):
        assert name in pqenv.__all__ and hasattr(pqenv, name), name


def test_governance_error_types_map_to_4xx() -> None:
    from pqenv import InvalidKeyIdError, NestedTransactionError, UnknownSuiteError
    from pqenv.errors import AuditIntegrityError
    from pqenv.signed_policy import SignedPolicyError

    cases: list[Exception] = [
        AuditIntegrityError("route state digest mismatch"),
        SignedPolicyError("EPOCH_JUMP_TOO_LARGE", "epoch step too large"),
        SignedPolicyError("BAD_ADMIN_KEY", "not a registry key"),
        InvalidKeyIdError("bad key id"),
        UnknownSuiteError("unknown suite"),
        NestedTransactionError("nested"),
    ]
    for exc in cases:
        status, _msg, _etype = _map_exception(exc)
        assert 400 <= status < 500, (exc, status)


def test_cli_oversized_policy_file_clean_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    keys = tmp_path / "k"
    assert cli_main(["keygen", "--role", "both", "--name", "a", "--out-dir", str(keys)]) == 0
    big = tmp_path / "policy.json"
    big.write_bytes(b"{" + b" " * (1024 * 1024 + 8) + b"}")
    plain = tmp_path / "p.bin"
    plain.write_bytes(b"synthetic")
    capsys.readouterr()
    rc = cli_main(
        [
            "seal",
            "--sender-key",
            str(keys / "a.sign.key.json"),
            "--recipient-pub",
            str(keys / "a.enc.pub.json"),
            "--policy",
            str(big),
            "-i",
            str(plain),
            "-o",
            str(tmp_path / "out.pqev"),
        ]
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "pqenv error" in err and "Traceback" not in err
    assert not (tmp_path / "out.pqev").exists()


# ---------------------------------------------------------------------------
# CLI terminal sanitising, port/timeout ranges, empty-scan banner
# ---------------------------------------------------------------------------


def test_cli_term_safe_strips_escapes_and_controls() -> None:
    import pqenv.cli as cli_module

    evil = "a\x1b[31mRED\x1b[0m\x1b]0;title\x07 b\rc \u202eevil\u202c \x07\x08\x9b\x7f ok"
    out = cli_module._term_safe(evil)
    assert "\x1b" not in out
    assert not any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in out)
    assert "\u202e" not in out and "\u202c" not in out
    assert "RED" in out and "ok" in out


@pytest.mark.parametrize(
    "extra", [["--port", "0"], ["--port", "70000"], ["--port", "-1"], ["--timeout", "nan"],
              ["--timeout", "inf"], ["--timeout", "0"], ["--timeout", "-1"], ["--timeout", "121"]]
)
def test_cli_tls_probe_rejects_bad_port_and_timeout(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, extra: list[str]
) -> None:
    import pqenv.cli as cli_module

    def _never(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("probe must not run")

    monkeypatch.setattr(cli_module, "probe_tls_endpoint", _never)
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["tls-probe", "--host", "example.invalid", *extra])
    assert exc_info.value.code == 2
    assert "Traceback" not in capsys.readouterr().err


class _FakeFinding:
    def __init__(self, fid: str, title: str, path: str) -> None:
        self.finding_id = fid
        self.title = title
        self.file_path = path
        self.severity = "INFO"


class _FakeReport:
    def __init__(self, findings: list[_FakeFinding]) -> None:
        self.findings = findings
        self.profile = "nsa-pp-26-4956"
        self.target = "/synthetic"
        self.readiness_score = 100
        self.scanned_files = 0
        self.assets: list[Any] = []
        self.severity_counts = {"INFO": len(findings)}


def test_cli_posture_scan_text_output_sanitized_and_empty_scan_prominent(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import pqenv.cli as cli_module

    report = _FakeReport(
        [
            _FakeFinding("SCAN-NOTHING-INSPECTED", "Nothing inspected", "/synthetic"),
            _FakeFinding("X509-UNPARSEABLE", "evil \x1b[2J\x1b]0;pwned\x07title\r", "/s/\u202ecod.pem"),
        ]
    )
    monkeypatch.setattr(cli_module, "scan_path", lambda *a, **k: report)
    rc = cli_main(["posture-scan", "--target", "."])
    captured = capsys.readouterr()
    assert rc == 0
    assert "\x1b" not in captured.out and "\r" not in captured.out and "\u202e" not in captured.out
    assert "X509-UNPARSEABLE" in captured.out
    first_line = captured.out.splitlines()[0]
    assert "SCAN-NOTHING-INSPECTED" in first_line
    assert "SCAN-NOTHING-INSPECTED" in captured.err


def test_cli_tls_probe_text_handles_unknown_fallback_and_sanitizes(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import types

    import pqenv.cli as cli_module

    fake = types.SimpleNamespace(
        profile="nsa-pp-26-4956",
        host="example.invalid",
        port=443,
        negotiated_version=None,
        cipher_name=None,
        cert_verified=False,
        tls12_fallback_accepted=None,
        probe_error="budget \x1b[31mexhausted\x1b[0m",
        pq_kex_status="unknown",
        epistemic_note="pq_kex_probed=False",
        findings=[_FakeFinding("TLS-PROBE-BUDGET-EXHAUSTED", "deadline\x07", "")],
    )
    monkeypatch.setattr(cli_module, "probe_tls_endpoint", lambda *a, **k: fake)
    rc = cli_main(["tls-probe", "--host", "example.invalid", "--timeout", "1"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "tls12_fallback=None" in out
    assert "TLS-PROBE-BUDGET-EXHAUSTED" in out
    assert "\x1b" not in out and "\x07" not in out
