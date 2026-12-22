# SPDX-License-Identifier: Apache-2.0
"""Hardened localhost HTTP daemon and JSON API for PQ-Sentinel (pqenv v2).

WARNING: Local research prototype only. Binds to 127.0.0.1 by default. Never use with real keys.
Not externally audited; no production-readiness claim.

Security boundary (summary):
- SERVER-HELD KEYS: an in-memory, lock-protected key registry holds all
  keypairs. Admin-only key generation returns PUBLIC keys / key IDs only.
  Seal/open/admit take route_id + server-held key IDs; any request containing
  private-key fields is rejected. Registry persistence across restarts and
  production key custody remain documented deployment blockers (fail closed
  when a key is unavailable).
- STORE POLICY + ADMIN AUTHZ: seal/open/admit source PeerPolicy and
  expected_context from AdmissionStore route records, never from request-body
  policy or PeerPolicy.default(). Admin routes (provision/suspend/resume/
  policy/killswitch/key-admin) require a separate X-PQEnv-Admin-Token
  constant-time check; when admin_token is unset those routes are disabled
  (503), never implicitly authorized by the normal bearer token. Killswitch
  accepts only a pqenv-signed-policy-v2 bundle (or server-signs with the
  registry-held admin key) and calls apply_signed_policy with store-pinned
  trust; admin private key JSON is never accepted. archive_read=true requires
  admin auth + reason + audit event.
- FAIL-CLOSED DEFAULTS: scan_root is required (None raises ValueError); UNC/
  device targets are rejected before resolve(); tls_allowlist defaults EMPTY
  (TLS probe disabled/403); allow_private_tls=False; SNI must equal the
  requested host; bounded probe concurrency and timeout caps.
- HTTP FRAMING: strict Content-Length fullmatch [0-9]+; duplicate CL, any
  Transfer-Encoding, and missing CL on POST (411) rejected; error responses
  set close_connection=True + Connection: close; urlsplit ValueError -> 400;
  Host/absolute-form authority validated against bound host + actual port
  (missing Host on HTTP/1.1 -> 400, duplicate Host -> 400, wrong Host port
  -> 403); TOTAL per-request monotonic read deadline (every recv is bounded
  by the time REMAINING until the deadline, so trickled bytes cannot extend
  it); bounded handler concurrency; client disconnects caught
  without traceback storms; generic client errors on unauthenticated paths.
- AUTH RATE LIMIT: thread-safe monotonic TWO-TIER failure counters: per
  (client IP, keyed hash of the attempted credential) buckets checked
  BEFORE verification, plus a bounded aggregate
  per-IP wrong-credential counter checked ONLY AFTER a failed verification —
  rotating distinct wrong tokens are throttled while the correct credential
  always returns 200. The raw credential is never stored; success
  clears only the relevant credential bucket; both maps have bounded
  cardinality.
- CSP/CONSOLE: script-src 'self' (no 'unsafe-inline'); console JS served from
  same-origin /console.js; default-src 'none' preserved.
- TOKEN FLOOR: bearer/admin tokens must be >= MIN_TOKEN_LENGTH visible
  ASCII characters with >= MIN_TOKEN_DISTINCT_CHARS distinct characters, and
  the admin token must differ from the bearer token (ValueError at startup).
- ADMIN LOCKOUT: admin-token guessing is throttled per client IP and checked BEFORE
  admin-token verification (no 200-vs-429 oracle; the correct admin token is
  refused during an admin lockout). Optional strict_auth_lockout applies the
  same oracle-free rule to the bearer tier (default off: the correct bearer
  token keeps succeeding during a lockout).
- AUDIT NOISE: unauthenticated failures are audited through a bounded noise
  throttle (one event per client per window plus a global cap, suppressed
  counts carried in the next event); admin actions are audited on a separate
  route id (_http_admin) that auth noise cannot reach; reserved _http_* route
  ids cannot be provisioned.
- BODY-LESS VERBS: GET/HEAD requests carrying Content-Length != 0 or Transfer-Encoding
  are rejected (400 + close): exactly one response per request.
- Duplicate Authorization / X-PQEnv-Token / admin headers, or conflicting
  Authorization vs X-PQEnv-Token values, are rejected (400).
- ERROR PAGES: every error (including stdlib 400/414/431/501) is JSON with the
  security headers; POST to GET-only public routes -> 405 before any
  body is read.
- LINGERING CLOSE: after an error response with request bytes still
  in flight, the server half-closes (FIN) and discards a bounded amount of
  input (bytes + grace) so the client reads the status instead of an RST.
- HEADER DEADLINE: a shorter header deadline (request line + headers) inside the TOTAL
  per-request deadline; idle keep-alive slots are released sooner.
- Client-facing messages are sanitized (absolute paths redacted, control
  characters removed, length bounded); typed string fields reject
  null/non-strings; invalid suite values are 400; the TLS-probe capacity
  limit is a 503 ServiceBusy; Windows binds use SO_EXCLUSIVEADDRUSE; IPv6
  hosts bind with AF_INET6; non-loopback binds log a loud warning. Scan
  responses still carry absolute paths (a deliberate design choice: the
  operator needs them to locate findings).
- Admit rejections before envelope authentication
  (audit_seq null) return a generic reason with epoch/suite_id null; the
  audit/verify chain check is single-flight with a 5 s result cache.
"""

from __future__ import annotations

import base64
import binascii
import errno
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import socket
import ssl
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BufferedIOBase
from pathlib import Path
from typing import Any, cast
from urllib.parse import parse_qs, urlsplit

from .admission import AdmissionOutcome, AdmissionStore, QuarantineRecord, RouteRecord
from .audit import AuditChainStatus, AuditLedger, hash_detail, immediate_transaction
from .console import (
    CONSOLE_CSS_ROUTE,
    CONSOLE_JS_ROUTE,
    DEFAULT_BANNER_NOTE,
    render_console_css,
    render_console_html,
    render_console_js,
)
from .envelope import EnvelopeInfo, inspect_envelope, open_envelope, seal_envelope
from .errors import (
    AdmissionError,
    AuditIntegrityError,
    AuthenticationError,
    DecryptionError,
    EnvelopeFormatError,
    KeystoreError,
    KeyValidationError,
    PolicyViolationError,
    PQEnvError,
)
from .keys import (
    EncryptionKeyPair,
    EncryptionPublicKey,
    SigningKeyPair,
    SigningPublicKey,
    generate_encryption_keypair,
    generate_signing_keypair,
)
from .policy import PeerPolicy
from .posture import SUPPORTED_PROFILES, export_cyclonedx_cbom, scan_path, validate_profile
from .queue_sim import run_adversarial_queue_demo
from .signed_policy import (
    SIGNED_POLICY_FORMAT_VERSION,
    SignedPolicyBundle,
    emergency_kill_switch,
)
from .suites import SUITE_BY_ID, SuiteId, SuiteSpec, get_suite
from .tls_probe import probe_tls_endpoint

MAX_REQUEST_BODY_BYTES = 1_048_576  # 1 MiB
SERVICE_VERSION = "0.3.0b4"

# --- Admin authz --------------------------------------------------------------
ADMIN_TOKEN_HEADER = "X-PQEnv-Admin-Token"
ADMIN_ROUTES = frozenset(
    {
        "/api/v1/routes/provision",
        "/api/v1/routes/suspend",
        "/api/v1/routes/resume",
        "/api/v1/policy/apply",
        "/api/v1/policy/killswitch",
        "/api/v1/envelope/keygen",
        "/api/v1/admin/keys",
    }
)
PUBLIC_ROUTES = frozenset({"/", "/api/v1/health", CONSOLE_JS_ROUTE, CONSOLE_CSS_ROUTE})

# --- Console CSP without any 'unsafe-inline' ------------------------------------
CONSOLE_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

# --- Token strength floor -------------------------------------------------------
# Tokens are bearer secrets compared in constant time; a floor makes online
# guessing infeasible regardless of the rate limiter (defence in depth).
# secrets.token_urlsafe(32) (the generated default) yields 43 characters.
MIN_TOKEN_LENGTH = 32
MIN_TOKEN_DISTINCT_CHARS = 10
MAX_TOKEN_LENGTH = 512
_TOKEN_CHARS_RE = re.compile(r"[\x21-\x7e]+")

# --- Audit routes ---------------------------------------------------------------
# Unauthenticated/unauthorized noise and privileged admin actions use SEPARATE
# audit route ids, so noise can never consume the admin-action event quota.
AUDIT_ROUTE_SECURITY = "_http_security"
AUDIT_ROUTE_ADMIN = "_http_admin"
RESERVED_ROUTE_PREFIX = "_http"
AUDIT_NOISE_WINDOW_SECONDS = 60.0
AUDIT_NOISE_EVENTS_PER_KEY = 1
AUDIT_NOISE_GLOBAL_EVENTS_PER_WINDOW = 30
AUDIT_NOISE_MAX_KEYS = 1024

# GET /api/v1/audit/verify runs a full
# verify_chain (plus the route-state pass) under the store lock. Results are
# cached process-wide for this many seconds and at most ONE verification runs
# at a time, so an authenticated client cannot stall the daemon by looping
# the endpoint. The response states the age of the result it returns.
AUDIT_VERIFY_CACHE_SECONDS = 5.0

# Generic reason for admit rejections before envelope authentication.
PREAUTH_REJECTION_REASON = "REJECTED_BEFORE_AUTHENTICATION"

# --- Auth rate limiting --------------------------------------------------------
AUTH_FAILURE_WINDOW_SECONDS = 60.0
AUTH_FAILURE_LOCKOUT_THRESHOLD = 10
AUTH_LOCKOUT_DURATION_SECONDS = 60.0
AUTH_MAX_TRACKED_CLIENTS = 1024

# --- Handler robustness + TOTAL read deadline ----------------------------------
# HANDLER_READ_TIMEOUT_SECONDS is the DEFAULT **TOTAL per-request read
# deadline** (monotonic), NOT a per-recv timeout: every recv is bounded by the
# time remaining until a fixed deadline, so trickled bytes cannot extend it
# (a per-recv timeout would be reset by every trickled byte).
HANDLER_READ_TIMEOUT_SECONDS = 15.0
# The request line + headers must arrive within this (shorter)
# deadline; the body may use the remainder of the TOTAL deadline. Also bounds
# how long an idle keep-alive connection can hold a handler slot.
HANDLER_HEADER_DEADLINE_SECONDS = 5.0
HANDLER_READ_DEADLINE_MIN_SECONDS = 0.1
HANDLER_READ_DEADLINE_MAX_SECONDS = 300.0
MAX_CONCURRENT_HANDLERS = 32
MAX_CONCURRENT_HANDLERS_CAP = 1024
MAX_CONCURRENT_TLS_PROBES = 4
TLS_PROBE_TIMEOUT_CAP_SECONDS = 10.0

# --- Response-first BOUNDED drain on the 413 path ----------------------------
# A real client that is still sending an oversized body must be able to read
# the 413 before the framework closes the socket. Closing with unread bytes in
# the receive queue RSTs the connection (client sees ConnectionAbortedError
# WinError 10053 in getresponse instead of the 413 — reproduced against
# tests/test_server_and_cli.py::test_server_auth_security_bounds_and_console).
# After the 413 is sent, the handler drains a BOUNDED amount of the unread
# body: a hard byte cap plus a short grace deadline. Never unbounded; the
# drain uses its own short grace and does NOT extend the TOTAL per-request
# read deadline (which governs normal request reads only).
#
# Generalized into a LINGERING
# CLOSE for every error response that leaves request bytes unread (413, but
# also 401/403/400/405/501 sent before the body was read). The server first
# half-closes its write side (FIN: the response is complete on the wire), then
# discards input until the client closes, the byte cap or the grace deadline.
# A short grace without a FIN races under load (client still
# sending when the socket was closed -> RST -> WinError 10053).
OVERSIZE_DRAIN_GRACE_SECONDS = 3.0
OVERSIZE_DRAIN_MAX_BYTES = 2 * MAX_REQUEST_BODY_BYTES  # 2 MiB hard cap
LINGER_MIN_DISCARD_BYTES = 64 * 1024  # also covers pipelined/undeclared bytes

# --- Strict Content-Length framing ----------------------------------------------
_CONTENT_LENGTH_RE = re.compile(r"[0-9]+")

# --- Private-key field rejection ------------------------------------------------
# Exact sensitive field names are flagged REGARDLESS of the value (a value-type
# exemption would let "sender_key": [] etc. through).
_PRIVATE_KEY_EXACT_FIELDS = frozenset(
    {
        # request-level private-key fields
        "sender_key",
        "recipient_key",
        "admin_key",
        "signing_private",
        "encryption_private",
        "sender_private",
        "recipient_private",
        "private_key",
        "privatekey",
        "signing_key",
        "encryption_key",
        # key-material fields
        "seed_pq",
        "sk_cl",
        "private_seed",
        "seed",
        # alternate private-key names
        "sk",
        "sk_pq",
        "priv",
        "private",
        "mlkem_priv",
        "mlkem_private",
        "mlkem_private_key",
        "mldsa_priv",
        "ml_dsa_priv",
        "mldsa_private",
        "ml_dsa_private",
        "slh_dsa_priv",
        "slhdsa_priv",
        "secret_key",
        "secret",
        "decryption_key",
        "decapsulation_key",
        "signing_private_key",
        "encryption_private_key",
        "private_key_pem",
        "private_key_json",
        "private_key_b64",
        "pq_private",
        "classical_private",
        "hybrid_private",
        "key_private",
        "private_material",
    }
)
# Substring-matched names are flagged for ALL value types
# (not only dict/str values). Verified against every
# legitimate request field of this API (console JS bodies, signed-policy
# bundle keys, policy dict keys): none contains these substrings.
_PRIVATE_KEY_NAME_SUBSTRINGS = ("priv", "seed", "secret")
# Nesting beyond this depth is NOT skipped — it FAILS CLOSED
# (the request is rejected). The cap bounds scan cost; json.loads itself
# refuses far deeper bodies (RecursionError -> 400 in _read_json_body).
_MAX_PRIVATE_KEY_SCAN_DEPTH = 100
_DEPTH_LIMIT_SENTINEL = "<nesting-depth-limit-exceeded>"

logger = logging.getLogger("pqenv.server")


class _BadRequestError(Exception):
    """Internal HTTP 400 marker."""


class _PayloadTooLargeError(Exception):
    """Internal HTTP 413 marker."""


class _ForbiddenError(Exception):
    """Internal HTTP 403 marker."""


class _LengthRequiredError(Exception):
    """Internal HTTP 411 marker (missing Content-Length on POST)."""


class _AdminRequiredError(Exception):
    """Internal HTTP 403 marker: admin token missing/invalid."""


class _AdminDisabledError(Exception):
    """Internal HTTP 503 marker: admin_token unset, admin routes disabled."""


class _RateLimitedError(Exception):
    """Internal HTTP 429 marker (auth lockout); carries Retry-After seconds."""

    def __init__(self, message: str = "", *, retry_after: int = int(AUTH_LOCKOUT_DURATION_SECONDS)) -> None:
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


class _RequestTimeoutError(Exception):
    """Internal HTTP 408 marker (TOTAL per-request read deadline hit)."""


class _UnauthorizedError(Exception):
    """Internal HTTP 401 marker (replaces the former "__UNAUTHORIZED__" sentinel)."""


class _NotFoundError(Exception):
    """Internal HTTP 404 marker for unknown endpoints (path echo is bounded)."""


class _MethodNotAllowedError(Exception):
    """Internal HTTP 405 marker (public routes are GET-only)."""


class _ServiceBusyError(Exception):
    """Internal HTTP 503 marker (bounded capacity, e.g. TLS probes)."""


# --- Client-facing message sanitizer --------------------------------------------
_MAX_CLIENT_MESSAGE_LEN = 300
_WIN_PATH_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s'\"<>|]*")
_UNC_PATH_RE = re.compile(r"\\\\[^\s'\"<>|]+")
_POSIX_PATH_RE = re.compile(r"(?<![\w.~:/-])/(?!api/)(?:[^\s/'\"<>|]+/)+[^\s'\"<>|]*")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _client_safe_message(text: str) -> str:
    """Return `text` safe for an HTTP client.

    Typed pqenv errors keep their specific, useful messages, but absolute
    filesystem paths (drive-letter, UNC, POSIX multi-segment) are redacted,
    control characters are replaced, and the length is bounded so request
    data reflected into an exception message cannot be echoed unbounded.
    """
    out = _CONTROL_CHARS_RE.sub(" ", str(text))
    out = _UNC_PATH_RE.sub("<path>", out)
    out = _WIN_PATH_RE.sub("<path>", out)
    out = _POSIX_PATH_RE.sub("<path>", out)
    out = out.strip()
    if len(out) > _MAX_CLIENT_MESSAGE_LEN:
        out = out[: _MAX_CLIENT_MESSAGE_LEN - 3] + "..."
    return out


def _validate_token_strength(value: str, label: str) -> str:
    """Strip and validate a bearer/admin token.

    Never echoes the token value in the error. Requirements: visible ASCII only
    (header-safe, no whitespace/control characters), length within
    MIN_TOKEN_LENGTH..MAX_TOKEN_LENGTH, and at least MIN_TOKEN_DISTINCT_CHARS
    distinct characters (rejects trivially repetitive values).
    """
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    token = value.strip()
    if not token:
        raise ValueError(f"{label} must not be empty")
    if not _TOKEN_CHARS_RE.fullmatch(token):
        raise ValueError(
            f"{label} must contain only visible ASCII characters (no whitespace or control "
            "characters)"
        )
    if not (MIN_TOKEN_LENGTH <= len(token) <= MAX_TOKEN_LENGTH):
        raise ValueError(
            f"{label} is too weak: it must be {MIN_TOKEN_LENGTH}..{MAX_TOKEN_LENGTH} characters "
            f"(got {len(token)}); generate one with: "
            "python -c \"import secrets; print(secrets.token_urlsafe(32))\""
        )
    if len(set(token)) < MIN_TOKEN_DISTINCT_CHARS:
        raise ValueError(
            f"{label} is too weak: fewer than {MIN_TOKEN_DISTINCT_CHARS} distinct characters"
        )
    return token


def is_loopback_host(host: str) -> bool:
    """True if `host` is a loopback bind address (127.0.0.0/8, ::1, localhost)."""
    value = host.strip().strip("[]").lower()
    if value == "localhost":
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def _decode_b64(text: Any, field_name: str) -> bytes:
    if not isinstance(text, str) or not text.strip():
        raise _BadRequestError(f"Field {field_name!r} must be a non-empty base64 string")
    cleaned = "".join(text.split())
    if "-" in cleaned or "_" in cleaned:
        cleaned = cleaned.replace("-", "+").replace("_", "/")
    pad = (-len(cleaned)) % 4
    if pad:
        cleaned += "=" * pad
    try:
        return base64.b64decode(cleaned.encode("ascii"), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise _BadRequestError(f"Invalid base64 encoding in field {field_name!r}") from exc


def _encode_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _find_private_key_field(obj: Any, depth: int = 0) -> str | None:
    """Recursively detect private-key material in a request body.

    Returns the offending field name, or None if the body is clean. Any
    request containing private-key fields is rejected before dispatch —
    private keys must never transit the HTTP API.

    - exact sensitive field names are flagged REGARDLESS of value;
    - substring-matched names ("priv"/"seed"/"secret") are flagged for ALL
      value types, not just dict/str;
    - alternate private-key names are covered (mlkem_priv, sk, ...);
    - nesting beyond _MAX_PRIVATE_KEY_SCAN_DEPTH FAILS CLOSED (returns the
      _DEPTH_LIMIT_SENTINEL) instead of silently skipping deep content.
    """
    if depth > _MAX_PRIVATE_KEY_SCAN_DEPTH:
        # Fail closed: deep content is never silently skipped.
        return _DEPTH_LIMIT_SENTINEL
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_norm = str(key).strip().lower()
            if key_norm in _PRIVATE_KEY_EXACT_FIELDS:
                return key_norm
            if any(sub in key_norm for sub in _PRIVATE_KEY_NAME_SUBSTRINGS):
                return key_norm
            found = _find_private_key_field(value, depth + 1)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_private_key_field(item, depth + 1)
            if found is not None:
                return found
    return None


def _split_host_port(host_header: str) -> tuple[str, int | None]:
    """Split a Host header value into (host, port | None).

    The port, when present, is parsed and validated by the
    caller. Malformed values (empty, unbracketed IPv6, bad port) raise
    _BadRequestError — fail closed.
    """
    value = host_header.strip()
    if not value:
        raise _BadRequestError("Empty Host header")
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            raise _BadRequestError("Malformed bracketed Host header")
        host = value[1:end]
        rest = value[end + 1:]
        if not rest:
            return host, None
        if not rest.startswith(":"):
            raise _BadRequestError("Malformed Host header")
        port_str = rest[1:]
    else:
        if value.count(":") > 1:
            # Bare IPv6 literal without brackets is invalid in a Host header.
            raise _BadRequestError("IPv6 Host literals must be bracketed")
        host, sep, port_str = value.partition(":")
        if not sep:
            return host.strip(), None
    if not port_str.isdigit():
        raise _BadRequestError("Invalid port in Host header")
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise _BadRequestError("Invalid port in Host header")
    return host.strip(), port


def _envelope_info_to_dict(info: EnvelopeInfo) -> dict[str, Any]:
    out: dict[str, Any] = {
        "suite_id": int(info.suite.suite_id),
        "suite_id_hex": f"0x{int(info.suite.suite_id):04x}",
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
    if info.policy_decision is not None:
        out["policy_decision"] = {
            "allowed": info.policy_decision.allowed,
            "mode": info.policy_decision.mode,
            "epoch": info.policy_decision.epoch,
            "suite_id": info.policy_decision.suite_id,
            "warning": info.policy_decision.warning,
        }
    return out


def _route_to_dict(route: RouteRecord) -> dict[str, Any]:
    return {
        "route_id": route.route_id,
        "sender_id": route.sender_id,
        "recipient_id": route.recipient_id,
        "expected_context": route.expected_context,
        "status": route.status,
        "active_epoch": route.active_epoch,
        "policy": route.policy.to_dict(),
        "updated_at": route.updated_at,
        "admin_key_id": route.admin_key_id,
    }


def _quarantine_to_dict(rec: QuarantineRecord) -> dict[str, Any]:
    return {
        "seq": rec.seq,
        "route_id": rec.route_id,
        "msg_id_hex": rec.msg_id_hex,
        "original_sha3": rec.original_sha3,
        "conflicting_sha3": rec.conflicting_sha3,
        "recorded_at": rec.recorded_at,
    }


def _parse_suite_field(raw: Any, field: str) -> SuiteSpec:
    """Resolve a JSON suite field via the registry; any invalid value -> 400.

    `get_suite` raises ValueError/TypeError for JSON booleans, non-ASCII digits,
    non-canonical strings and unregistered ids; these map to 400 rather than a
    generic 422 "Invalid request". Only ints (not bool) and strings are accepted.
    """
    if isinstance(raw, bool) or not isinstance(raw, (int, str)):
        raise _BadRequestError(f"Field {field!r} must be a registered suite id or name")
    try:
        return get_suite(raw)
    except (TypeError, ValueError, KeyError) as exc:
        raise _BadRequestError(f"Field {field!r} is not a registered suite") from exc


def _map_exception(exc: Exception) -> tuple[int, str, str]:
    """Map internal exceptions to (status, message, error_type).

    Client-input errors keep specific messages; internal/unexpected
    errors return a GENERIC message so no internal exception text (paths,
    stack details) leaks to clients — especially on unauthenticated paths.
    """
    if isinstance(exc, _PayloadTooLargeError):
        return int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE), "Request body too large", "PayloadTooLarge"
    if isinstance(exc, _LengthRequiredError):
        return int(HTTPStatus.LENGTH_REQUIRED), "Content-Length required", "LengthRequired"
    if isinstance(exc, _RateLimitedError):
        return (
            int(HTTPStatus.TOO_MANY_REQUESTS),
            "Too many authentication failures; try again later",
            "RateLimited",
        )
    if isinstance(exc, _UnauthorizedError):
        return (
            int(HTTPStatus.UNAUTHORIZED),
            "Unauthorized: missing or invalid API token",
            "Unauthorized",
        )
    if isinstance(exc, _NotFoundError):
        return (
            int(HTTPStatus.NOT_FOUND),
            _client_safe_message(f"Unknown endpoint: {str(exc)[:200]}"),
            "NotFound",
        )
    if isinstance(exc, _MethodNotAllowedError):
        return int(HTTPStatus.METHOD_NOT_ALLOWED), "Method not allowed", "MethodNotAllowed"
    if isinstance(exc, _ServiceBusyError):
        return (
            int(HTTPStatus.SERVICE_UNAVAILABLE),
            _client_safe_message(str(exc)) or "Service busy; try again later",
            "ServiceBusy",
        )
    if isinstance(exc, _RequestTimeoutError):
        return (
            int(HTTPStatus.REQUEST_TIMEOUT),
            "Total per-request read deadline exceeded",
            "RequestTimeout",
        )
    if isinstance(exc, _AdminDisabledError):
        return (
            int(HTTPStatus.SERVICE_UNAVAILABLE),
            "Admin routes are disabled (no admin_token configured)",
            "AdminDisabled",
        )
    if isinstance(exc, _AdminRequiredError):
        return int(HTTPStatus.FORBIDDEN), "Admin token required", "AdminRequired"
    # Typed messages stay specific but pass through _client_safe_message
    # (absolute paths redacted, control characters removed, length bounded).
    safe = _client_safe_message(str(exc))
    if isinstance(exc, _BadRequestError):
        return int(HTTPStatus.BAD_REQUEST), safe, "BadRequest"
    if isinstance(exc, _ForbiddenError):
        return int(HTTPStatus.FORBIDDEN), safe, "Forbidden"
    if isinstance(exc, (EnvelopeFormatError, KeyValidationError, KeystoreError, DecryptionError)):
        return int(HTTPStatus.BAD_REQUEST), safe, type(exc).__name__
    if isinstance(exc, (PolicyViolationError, AuthenticationError)):
        return int(HTTPStatus.FORBIDDEN), safe, type(exc).__name__
    if isinstance(exc, (AdmissionError, AuditIntegrityError)):
        return int(HTTPStatus.CONFLICT), safe, type(exc).__name__
    if isinstance(exc, PQEnvError):
        return int(HTTPStatus.UNPROCESSABLE_ENTITY), safe, type(exc).__name__
    if isinstance(exc, FileNotFoundError):
        return int(HTTPStatus.NOT_FOUND), "Resource not found", "NotFound"
    if isinstance(exc, ValueError):
        return int(HTTPStatus.UNPROCESSABLE_ENTITY), "Invalid request", "ValidationError"
    if isinstance(exc, (KeyError, TypeError)):
        return int(HTTPStatus.BAD_REQUEST), "Invalid or missing field", "BadRequest"
    if isinstance(exc, (ssl.SSLError, OSError)):
        return int(HTTPStatus.BAD_GATEWAY), "Upstream network/TLS error", "UpstreamError"
    # Generic: never leak raw internal exception text to clients.
    logger.warning("Unhandled internal error: %r", exc)
    return int(HTTPStatus.INTERNAL_SERVER_ERROR), "Internal server error", "InternalError"


# ---------------------------------------------------------------------------
# Server-held key registry (in-memory, lock-protected)
# ---------------------------------------------------------------------------


class ServerKeyRegistry:
    """In-memory, lock-protected registry of server-held keypairs.

    Private key material NEVER leaves this registry through the HTTP API.
    Admin-only key generation stores keypairs here and returns PUBLIC keys
    and key IDs only. Seal/open/admit reference keys by ID.

    DEPLOYMENT BLOCKERS (documented, not solved in this pass):
    - The registry is IN-MEMORY ONLY: all keys are lost on restart.
      Persistence (e.g. via the keystore vault format) is a deployment
      requirement and deliberately NOT implemented here.
    - Production key custody/rotation/HSM backing remains a deployment
      blocker. This prototype registry is for synthetic loopback testing.
    - When a referenced key ID is unavailable the registry FAILS CLOSED
      (KeyValidationError), never silently generates or substitutes.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._signing_keypairs: dict[str, SigningKeyPair] = {}
        self._encryption_keypairs: dict[str, EncryptionKeyPair] = {}

    def generate_signing_keypair(self, suite: Any) -> SigningKeyPair:
        """Generate and store a signing keypair; return the keypair (server-internal)."""
        kp = generate_signing_keypair(suite)
        with self._lock:
            self._signing_keypairs[kp.key_id_hex] = kp
        return kp

    def generate_encryption_keypair(self, suite: Any) -> EncryptionKeyPair:
        """Generate and store an encryption keypair; return the keypair (server-internal)."""
        kp = generate_encryption_keypair(suite)
        with self._lock:
            self._encryption_keypairs[kp.key_id_hex] = kp
        return kp

    def get_signing_keypair(self, key_id_hex: str) -> SigningKeyPair:
        """Load a server-held signing keypair by ID. Fails closed if unavailable."""
        norm = key_id_hex.strip().lower()
        with self._lock:
            kp = self._signing_keypairs.get(norm)
        if kp is None:
            raise KeyValidationError(
                f"Server-held signing key {norm!r} is not available in the registry "
                "(fail closed; registry is in-memory and does not persist across restarts)"
            )
        return kp

    def get_encryption_keypair(self, key_id_hex: str) -> EncryptionKeyPair:
        """Load a server-held encryption keypair by ID. Fails closed if unavailable."""
        norm = key_id_hex.strip().lower()
        with self._lock:
            kp = self._encryption_keypairs.get(norm)
        if kp is None:
            raise KeyValidationError(
                f"Server-held encryption key {norm!r} is not available in the registry "
                "(fail closed; registry is in-memory and does not persist across restarts)"
            )
        return kp

    def get_signing_public(self, key_id_hex: str) -> SigningPublicKey:
        """Load the PUBLIC part of a server-held signing key. Fails closed if unavailable."""
        return self.get_signing_keypair(key_id_hex).public

    def get_encryption_public(self, key_id_hex: str) -> EncryptionPublicKey:
        """Load the PUBLIC part of a server-held encryption key. Fails closed if unavailable."""
        return self.get_encryption_keypair(key_id_hex).public

    def list_public_keys(self) -> list[dict[str, Any]]:
        """List all registry key IDs with their PUBLIC key JSON (never private material)."""
        with self._lock:
            out: list[dict[str, Any]] = [
                {
                    "key_id": kid,
                    "role": "signing",
                    "suite_id": int(kp.suite.suite_id),
                    "public": kp.public.to_dict(),
                }
                for kid, kp in sorted(self._signing_keypairs.items())
            ]
            out.extend(
                {
                    "key_id": kid,
                    "role": "encryption",
                    "suite_id": int(kp.suite.suite_id),
                    "public": kp.public.to_dict(),
                }
                for kid, kp in sorted(self._encryption_keypairs.items())
            )
        return out


# ---------------------------------------------------------------------------
# Auth rate limiter (thread-safe, monotonic, bounded cardinality)
# ---------------------------------------------------------------------------


class AuthRateLimiter:
    """Thread-safe monotonic failure counters with TWO-TIER lockout.

    A single shared per-IP counter would let any local process lock out ALL
    clients on 127.0.0.1, including the correct credential, with 10 bad-token
    requests. The two tiers avoid that WITHOUT weakening brute-force
    throttling against rotating distinct wrong tokens. The client key is the
    IP only (not IP:port).

    Tier 1 — per (client IP, credential hash) buckets, checked BEFORE
      verification: N failures within the window for one bucket -> lockout of
      THAT bucket; other credentials from the same IP are unaffected, so a
      wrong-token flood cannot lock out the correct credential.
    Tier 2 — aggregate per client IP wrong-credential counter, checked ONLY
      AFTER a verification has FAILED (never before valid-credential
      verification): N aggregate failures within the window for one IP ->
      aggregate lockout of that IP's wrong-credential attempts. Rotating
      distinct wrong tokens therefore cannot evade throttling, while the
      correct credential still returns 200 during an aggregate lockout.

    - Buckets are keyed by (client_key, cred_hash): the client IP (NOT
      IP:port, so reconnecting does not bypass; spoofed forwarding headers
      are ignored by the caller) plus a KEYED HASH of the attempted
      credential. The raw credential is never stored here — callers pass
      only the hash (see PQSentinelServer.hash_credential). The aggregate
      maps are keyed by client IP only.
    - Success clears ONLY the relevant tier-1 bucket — never the aggregate
      tier (which counts only failed verifications and ages out via the
      sliding window).
    - Cardinality is bounded for BOTH maps: oldest entries are evicted beyond
      the cap (separate caps for the per-credential maps and the aggregate
      maps), so attackers cannot grow either map without bound.
    """

    def __init__(
        self,
        *,
        window_seconds: float = AUTH_FAILURE_WINDOW_SECONDS,
        lockout_threshold: int = AUTH_FAILURE_LOCKOUT_THRESHOLD,
        lockout_duration_seconds: float = AUTH_LOCKOUT_DURATION_SECONDS,
        max_tracked_clients: int = AUTH_MAX_TRACKED_CLIENTS,
    ) -> None:
        self._window = float(window_seconds)
        self._threshold = int(lockout_threshold)
        self._lockout_duration = float(lockout_duration_seconds)
        self._max_clients = int(max_tracked_clients)
        self._lock = threading.Lock()
        # Tier 1: per (client IP, credential hash) buckets.
        self._failures: dict[tuple[str, str], list[float]] = {}
        self._lockouts: dict[tuple[str, str], float] = {}
        # Tier 2: aggregate per client IP wrong-credential counter.
        self._agg_failures: dict[str, list[float]] = {}
        self._agg_lockouts: dict[str, float] = {}

    def _now(self) -> float:
        return time.monotonic()

    def _evict_if_needed(self) -> None:
        """Bound cardinality of the tier-1 per-credential maps (oldest evicted)."""
        total = len(self._failures) + len(self._lockouts)
        if total <= self._max_clients:
            return
        candidates: list[tuple[float, tuple[str, str]]] = []
        for key, stamps in self._failures.items():
            candidates.append((stamps[-1] if stamps else 0.0, key))
        for key, until in self._lockouts.items():
            candidates.append((until, key))
        candidates.sort(key=lambda item: item[0])
        excess = total - self._max_clients
        for _, key in candidates[:excess]:
            self._failures.pop(key, None)
            self._lockouts.pop(key, None)

    def is_locked_out(self, client_key: str, cred_hash: str) -> bool:
        """Return True if this (client, credential) bucket is locked out (429)."""
        now = self._now()
        key = (client_key, cred_hash)
        with self._lock:
            until = self._lockouts.get(key)
            if until is not None:
                if now < until:
                    return True
                del self._lockouts[key]
            return False

    def record_failure(self, client_key: str, cred_hash: str) -> bool:
        """Record an auth failure for one bucket. True if it triggered a lockout."""
        now = self._now()
        key = (client_key, cred_hash)
        with self._lock:
            stamps = self._failures.setdefault(key, [])
            cutoff = now - self._window
            while stamps and stamps[0] < cutoff:
                stamps.pop(0)
            stamps.append(now)
            self._evict_if_needed()
            if len(stamps) >= self._threshold:
                self._lockouts[key] = now + self._lockout_duration
                self._failures.pop(key, None)
                return True
            return False

    def record_success(self, client_key: str, cred_hash: str) -> None:
        """Clear failure history for ONE tier-1 (client, credential) bucket.

        Deliberately does NOT touch the aggregate tier: it counts only failed
        verifications, is never checked before valid-credential verification,
        and ages out via the sliding window.
        """
        key = (client_key, cred_hash)
        with self._lock:
            self._failures.pop(key, None)
            self._lockouts.pop(key, None)

    # --- Tier 2: aggregate per-IP wrong-credential counter --------------------

    def _evict_aggregate_if_needed(self) -> None:
        """Bound cardinality of the aggregate maps (oldest evicted beyond cap)."""
        total = len(self._agg_failures) + len(self._agg_lockouts)
        if total <= self._max_clients:
            return
        candidates: list[tuple[float, str]] = []
        for key, stamps in self._agg_failures.items():
            candidates.append((stamps[-1] if stamps else 0.0, key))
        for key, until in self._agg_lockouts.items():
            candidates.append((until, key))
        candidates.sort(key=lambda item: item[0])
        excess = total - self._max_clients
        for _, key in candidates[:excess]:
            self._agg_failures.pop(key, None)
            self._agg_lockouts.pop(key, None)

    def is_aggregate_locked_out(self, client_key: str) -> bool:
        """True if the aggregate per-IP wrong-credential lockout is active.

        Callers must invoke this ONLY after a credential verification has
        failed — never before valid-credential verification.
        """
        now = self._now()
        with self._lock:
            until = self._agg_lockouts.get(client_key)
            if until is not None:
                if now < until:
                    return True
                del self._agg_lockouts[client_key]
            return False

    def record_aggregate_failure(self, client_key: str) -> bool:
        """Record an aggregate per-IP wrong-credential failure.

        Counts ONLY failed verifications (callers invoke this exclusively on
        the invalid-credential path). Returns True if this failure triggered
        the aggregate lockout. Rotating distinct wrong tokens from one IP
        accumulate here even though each has its own tier-1 bucket.
        """
        now = self._now()
        with self._lock:
            stamps = self._agg_failures.setdefault(client_key, [])
            cutoff = now - self._window
            while stamps and stamps[0] < cutoff:
                stamps.pop(0)
            stamps.append(now)
            self._evict_aggregate_if_needed()
            if len(stamps) >= self._threshold:
                self._agg_lockouts[client_key] = now + self._lockout_duration
                self._agg_failures.pop(client_key, None)
                return True
            return False

    def aggregate_retry_after(self, client_key: str) -> int:
        """Seconds until the aggregate lockout of `client_key` ends (>= 1)."""
        now = self._now()
        with self._lock:
            until = self._agg_lockouts.get(client_key, now)
        return max(1, int(until - now + 0.999))


class _AuditNoiseThrottle:
    """Bounded admission of high-volume security events into the audit chain.

    Unauthenticated callers must not be able to (a) exhaust the audit quota of
    the security route, (b) force one SQLite IMMEDIATE transaction per failed
    request, or (c) displace privileged admin events (those use a separate
    route id). Per key (e.g. action + client IP) at most `events_per_key`
    events are admitted per fixed window, and at most `global_events` across
    all keys; everything else is COUNTED, and the count is carried in the
    detail of the next admitted event for that key, so no failure is silently
    lost. Key cardinality is bounded (oldest windows evicted). Thread-safe.
    """

    def __init__(
        self,
        *,
        window_seconds: float = AUDIT_NOISE_WINDOW_SECONDS,
        events_per_key: int = AUDIT_NOISE_EVENTS_PER_KEY,
        global_events: int = AUDIT_NOISE_GLOBAL_EVENTS_PER_WINDOW,
        max_keys: int = AUDIT_NOISE_MAX_KEYS,
    ) -> None:
        self._window = float(window_seconds)
        self._per_key = int(events_per_key)
        self._global = int(global_events)
        self._max_keys = int(max_keys)
        self._lock = threading.Lock()
        # key -> [window_start, admitted_in_window, suppressed_since_last_admit]
        self._keys: dict[str, list[float]] = {}
        self._global_start = time.monotonic()
        self._global_admitted = 0

    def admit(self, key: str) -> tuple[bool, int]:
        """Return (admit, suppressed_count_carried_into_this_event)."""
        now = time.monotonic()
        with self._lock:
            if now - self._global_start >= self._window:
                self._global_start = now
                self._global_admitted = 0
            state = self._keys.get(key)
            if state is None:
                if len(self._keys) >= self._max_keys:
                    oldest = min(self._keys, key=lambda k: self._keys[k][0])
                    del self._keys[oldest]
                state = [now, 0.0, 0.0]
                self._keys[key] = state
            elif now - state[0] >= self._window:
                state[0] = now
                state[1] = 0.0
            if state[1] < self._per_key and self._global_admitted < self._global:
                state[1] += 1
                self._global_admitted += 1
                carried = int(state[2])
                state[2] = 0.0
                return True, carried
            state[2] += 1
            return False, 0


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------


class PQSentinelServer(ThreadingHTTPServer):
    """Threaded HTTP daemon exposing the PQ-Sentinel operations console and JSON APIs.

    Hardening: bounded handler concurrency, client-disconnect containment,
    server-held key registry, optional admin token, fail-closed scan_root and
    TLS allowlist defaults.
    """

    daemon_threads = True
    # On Windows SO_REUSEADDR lets another socket co-bind a LISTENING
    # port; use SO_EXCLUSIVEADDRUSE there instead (see server_bind). POSIX keeps
    # SO_REUSEADDR (TIME_WAIT rebind only; no co-bind of a live listener).
    allow_reuse_address = sys.platform != "win32"

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        data_dir: Path,
        token: str,
        scan_root: Path,
        admin_token: str | None = None,
        tls_allowlist: frozenset[str] = frozenset(),
        allow_private_tls: bool = False,
        key_registry: ServerKeyRegistry | None = None,
        handler_read_deadline_seconds: float = HANDLER_READ_TIMEOUT_SECONDS,
        max_concurrent_handlers: int = MAX_CONCURRENT_HANDLERS,
        header_read_deadline_seconds: float | None = None,
        strict_auth_lockout: bool = False,
    ) -> None:
        if not (HANDLER_READ_DEADLINE_MIN_SECONDS <= handler_read_deadline_seconds <= HANDLER_READ_DEADLINE_MAX_SECONDS):
            raise ValueError(
                f"handler_read_deadline_seconds must be in "
                f"{HANDLER_READ_DEADLINE_MIN_SECONDS}..{HANDLER_READ_DEADLINE_MAX_SECONDS}"
            )
        if header_read_deadline_seconds is None:
            header_read_deadline_seconds = min(
                HANDLER_HEADER_DEADLINE_SECONDS, float(handler_read_deadline_seconds)
            )
        if not (
            HANDLER_READ_DEADLINE_MIN_SECONDS
            <= header_read_deadline_seconds
            <= handler_read_deadline_seconds
        ):
            raise ValueError(
                "header_read_deadline_seconds must be in "
                f"{HANDLER_READ_DEADLINE_MIN_SECONDS}..handler_read_deadline_seconds"
            )
        if not (1 <= max_concurrent_handlers <= MAX_CONCURRENT_HANDLERS_CAP):
            raise ValueError(f"max_concurrent_handlers must be in 1..{MAX_CONCURRENT_HANDLERS_CAP}")
        # IPv6 literals need an AF_INET6 listening socket.
        if ":" in str(server_address[0]):
            self.address_family = socket.AF_INET6
        self.data_dir = data_dir
        self.token = token
        self.scan_root = scan_root  # REQUIRED (fail-closed; None rejected in create_server)
        self.admin_token = admin_token
        self.tls_allowlist = tls_allowlist  # exact lowercase "host:port"; EMPTY = disabled
        self.allow_private_tls = allow_private_tls
        self.key_registry = key_registry if key_registry is not None else ServerKeyRegistry()
        self.rate_limiter = AuthRateLimiter()
        # Admin-token guesses are throttled per client IP with an
        # aggregate counter that is checked BEFORE admin-token verification
        # (no success oracle). Only presented-but-wrong admin tokens count.
        self.admin_rate_limiter = AuthRateLimiter()
        # Opt-in oracle-free bearer lockout (off by default for availability).
        self.strict_auth_lockout = bool(strict_auth_lockout)
        # Bounded audit admission for unauthenticated noise.
        self.audit_noise_throttle = _AuditNoiseThrottle()
        # Single-flight + short TTL cache for full chain verification.
        self._verify_lock = threading.Lock()
        self._verify_cache: tuple[float, AuditChainStatus] | None = None
        # TOTAL per-request monotonic read deadline (seconds).
        self.handler_read_deadline_seconds = float(handler_read_deadline_seconds)
        # Request line + headers deadline (<= the TOTAL deadline).
        self.header_read_deadline_seconds = float(header_read_deadline_seconds)
        # Per-process random key for hashing attempted credentials
        # into rate-limit buckets. Never persisted; the raw credential is
        # never stored, logged, or used as a dict key.
        self._credential_hash_key = secrets.token_bytes(32)
        self._tls_probe_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_TLS_PROBES)
        self._handler_semaphore = threading.BoundedSemaphore(max_concurrent_handlers)
        self.db_path = data_dir / "pqsentinel.db"
        self.store = AdmissionStore(self.db_path)
        self.audit: AuditLedger = self.store.audit
        self._closed = False
        self._thread: threading.Thread | None = None
        super().__init__(server_address, _PQSentinelHandler)

    def verify_chain_bounded(self) -> tuple[AuditChainStatus, float]:
        """Return `(status, age_seconds)` for the full audit-chain verification.

        Single-flight with a short TTL. Concurrent callers wait for
        the one running verification and then reuse its result; a result is
        reused for at most AUDIT_VERIFY_CACHE_SECONDS. A tamper that happens
        after a cached verification is reported at most that many seconds late
        (the age is returned to the client so this is never hidden).
        """
        with self._verify_lock:
            now = time.monotonic()
            cached = self._verify_cache
            if cached is not None and now - cached[0] < AUDIT_VERIFY_CACHE_SECONDS:
                return cached[1], now - cached[0]
            status = self.audit.verify_chain(raise_on_error=False)
            self._verify_cache = (time.monotonic(), status)
            return status, 0.0

    def server_bind(self) -> None:
        """Bind the listener; exclusive address use on Windows."""
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if sys.platform == "win32" and exclusive is not None:
            self.socket.setsockopt(socket.SOL_SOCKET, int(exclusive), 1)
        super().server_bind()

    @property
    def url(self) -> str:
        host = str(self.server_address[0])
        port = int(self.server_address[1])
        if ":" in host and not host.startswith("["):
            return f"http://[{host}]:{port}"
        return f"http://{host}:{port}"

    def hash_credential(self, candidate: str | None) -> str:
        """Keyed HMAC-SHA256 of an attempted credential, for rate-limit bucketing.

        The RAW credential is never stored, logged, or used as a
        dict key — only this keyed hash. The key is random per server process
        and never persisted, so the hashes are not offline-brute-forceable
        from a memory dump. An absent/empty credential maps to a fixed
        "<absent>" bucket per client IP.
        """
        msg = b"<absent>" if not candidate else candidate.encode("utf-8")
        return hmac.new(self._credential_hash_key, msg, hashlib.sha256).hexdigest()

    def start_background(self) -> threading.Thread:
        """Start `serve_forever()` in a background daemon thread and return it."""
        if self._thread is not None and self._thread.is_alive():
            return self._thread
        t = threading.Thread(target=self.serve_forever, name="pq-sentinel-http", daemon=True)
        t.start()
        self._thread = t
        return t

    def shutdown(self) -> None:
        """Stop the HTTP loop and join any background server thread."""
        super().shutdown()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        self._thread = None

    def server_close(self) -> None:
        """Close listening socket and SQLite store."""
        try:
            super().server_close()
        finally:
            if not self._closed:
                self._closed = True
                self.store.close()

    def __enter__(self) -> PQSentinelServer:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.shutdown()
        self.server_close()

    # --- Bounded handler concurrency -----------------------------------------

    def process_request(self, request: Any, client_address: Any) -> None:
        """Bound concurrent handler threads; refuse (close) beyond the cap."""
        if not self._handler_semaphore.acquire(blocking=False):
            logger.warning(
                "Handler concurrency cap reached; dropping connection from %s", client_address
            )
            try:
                request.close()
            except OSError:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._handler_semaphore.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._handler_semaphore.release()

    # --- Client-disconnect containment (no traceback storms) ----------------

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Suppress expected client-disconnect noise; log real errors."""
        exc = sys.exc_info()[1]
        if isinstance(
            exc,
            (
                ConnectionAbortedError,
                ConnectionResetError,
                BrokenPipeError,
                TimeoutError,
                socket.timeout,
            ),
        ):
            logger.debug("Client disconnected from %s: %r", client_address, exc)
            return
        super().handle_error(request, client_address)


# ---------------------------------------------------------------------------
# TOTAL per-request monotonic read deadline
# ---------------------------------------------------------------------------


class _DeadlineExceeded(TimeoutError):
    """Raised when the TOTAL per-request read deadline is exceeded.

    Subclasses TimeoutError so BaseHTTPRequestHandler.handle_one_request
    turns it into a connection close (thread released) when it fires while
    reading the request line / headers.
    """


class _DeadlineReader:
    """Buffered socket reader enforcing a TOTAL monotonic read deadline.

    A per-recv socket timeout is reset by every trickled byte, so a slow
    trickle would pin a handler thread forever. Here every recv is bounded by the time REMAINING until a
    fixed monotonic deadline, so trickling bytes cannot extend the total
    time a request read may take. The deadline is reset once per request
    (see _PQSentinelHandler.handle_one_request) and covers the request line,
    the headers and the body of that request.

    Exceeding the deadline raises _DeadlineExceeded. The socket timeout is
    always left at a bounded value, so response writes can never block
    indefinitely either.
    """

    _RECV_CHUNK = 65536

    def __init__(
        self,
        sock: socket.socket,
        deadline_seconds: float,
        header_deadline_seconds: float | None = None,
    ) -> None:
        self._sock = sock
        self._deadline_seconds = float(deadline_seconds)
        # Optional shorter deadline for the request line + headers
        # (defaults to the TOTAL deadline -> unchanged single-phase behaviour).
        self._header_deadline_seconds = (
            self._deadline_seconds
            if header_deadline_seconds is None
            else min(float(header_deadline_seconds), self._deadline_seconds)
        )
        self._request_start = time.monotonic()
        self._deadline = self._request_start + self._header_deadline_seconds
        self._buf = bytearray()
        self._eof = False
        self.closed = False
        # Set when the deadline fired; such connections are never lingered.
        self.deadline_exceeded = False
        # Bound every subsequent socket operation from the start.
        self._sock.settimeout(self._deadline_seconds)

    def reset_deadline(self) -> None:
        """Start a fresh request (called once per request): header phase first."""
        self._request_start = time.monotonic()
        self._deadline = self._request_start + self._header_deadline_seconds
        self.deadline_exceeded = False

    @property
    def at_eof(self) -> bool:
        """True once the peer has closed its write side."""
        return self._eof

    def begin_body_phase(self) -> None:
        """Headers are complete: the body may use the rest of the TOTAL deadline."""
        self._deadline = self._request_start + self._deadline_seconds

    @property
    def has_buffered_input(self) -> bool:
        """True if unread request bytes are already buffered."""
        return bool(self._buf)

    def _recv_more(self) -> None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            self.deadline_exceeded = True
            raise _DeadlineExceeded("total per-request read deadline exceeded")
        # Bound THIS recv by the time remaining until the deadline — not by a
        # fresh full timeout (that is what a trickle resets forever).
        self._sock.settimeout(remaining)
        try:
            chunk = self._sock.recv(self._RECV_CHUNK)
        except socket.timeout as exc:
            self.deadline_exceeded = True
            raise _DeadlineExceeded("total per-request read deadline exceeded") from exc
        if not chunk:
            self._eof = True
        else:
            self._buf.extend(chunk)

    def read(self, size: int = -1) -> bytes:
        """Read up to `size` bytes (all remaining bytes when size < 0)."""
        if size is None or size < 0:
            while not self._eof:
                self._recv_more()
            size = len(self._buf)
        while len(self._buf) < size and not self._eof:
            self._recv_more()
        out = bytes(self._buf[:size])
        del self._buf[:size]
        return out

    def readline(self, limit: int = -1) -> bytes:
        """Read one line (through b"\\n"), at most `limit` bytes when limit >= 0."""
        while True:
            idx = self._buf.find(b"\n")
            if idx >= 0 and (limit < 0 or idx + 1 <= limit):
                out = bytes(self._buf[: idx + 1])
                del self._buf[: idx + 1]
                return out
            if limit >= 0 and len(self._buf) >= limit:
                out = bytes(self._buf[:limit])
                del self._buf[:limit]
                return out
            if self._eof:
                out = bytes(self._buf)
                self._buf.clear()
                return out
            self._recv_more()

    def close(self) -> None:
        """Mark closed and drop the buffer (the framework closes the socket)."""
        self.closed = True
        self._buf.clear()

    def discard_bounded(self, max_bytes: int, grace_seconds: float) -> int:
        """Bounded discard of unread bytes (response-first drain).

        After an error response (e.g. 413) has been sent and
        flushed, drain up to `max_bytes` of the unread request body within a
        short `grace_seconds` monotonic deadline, so a real client can finish
        sending its body and read the response before the framework closes the
        socket (closing with unread bytes in the receive queue would RST the
        connection). Bounded in BOTH bytes and time; returns the number of
        bytes discarded. Never raises on timeout/EOF/OSError — the connection
        is being closed anyway. Does not touch the reader's TOTAL request
        deadline (normal request reads are unaffected).
        """
        if max_bytes <= 0 or grace_seconds <= 0:
            return 0
        deadline = time.monotonic() + grace_seconds
        discarded = 0
        # Consume anything already buffered first.
        if self._buf:
            take = min(len(self._buf), max_bytes)
            del self._buf[:take]
            discarded += take
        while discarded < max_bytes and not self._eof:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            self._sock.settimeout(remaining)
            try:
                chunk = self._sock.recv(min(self._RECV_CHUNK, max_bytes - discarded))
            except OSError:
                # socket.timeout (== TimeoutError, an OSError) or a reset peer:
                # stop draining; the framework closes the connection anyway.
                break
            if not chunk:
                self._eof = True
                break
            discarded += len(chunk)
        return discarded


class _PQSentinelHandler(BaseHTTPRequestHandler):
    """HTTP request handler with bearer auth, admin authz, strict framing, and error mapping."""

    protocol_version = "HTTP/1.1"
    # Default TOTAL per-request read deadline. NOTE: this is NOT
    # applied as a per-recv socket timeout — see setup(): reads are bounded by
    # _DeadlineReader, which caps every recv at the time remaining until a
    # fixed monotonic deadline. The attribute is kept as the default value
    # source (mirrored into PQSentinelServer.handler_read_deadline_seconds).
    timeout = HANDLER_READ_TIMEOUT_SECONDS

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logger.debug("%s - %s", self.address_string(), format % args)

    # --- TOTAL per-request read deadline ----------------------------------------

    def setup(self) -> None:
        """Wire the connection, then swap in the deadline-bounded reader.

        StreamRequestHandler.setup() applies ``self.timeout`` as a PER-RECV
        socket timeout; every trickled byte resets that wait, so a slow
        trickle pins a handler thread forever. We call
        super().setup() for the standard connection/wfile wiring, then
        replace the buffered rfile with a _DeadlineReader that bounds EVERY
        recv by the time remaining until a fixed monotonic deadline. (The
        per-recv timeout super() applied is superseded immediately: the
        reader re-sets the socket timeout before every recv.)
        """
        super().setup()
        previous_rfile = self.rfile
        self.rfile = cast(
            BufferedIOBase,
            _DeadlineReader(
                self.connection,
                self._srv.handler_read_deadline_seconds,
                self._srv.header_read_deadline_seconds,
            ),
        )
        # Closing the makefile only drops its reference on the socket; the
        # socket itself stays open (verified on this host) and is closed by
        # the framework's shutdown_request at the end of the connection.
        previous_rfile.close()
        self._headers_parsed = False
        self._body_consumed = False

    def handle_one_request(self) -> None:
        """Reset the read deadline, handle one request, linger-close on errors.

        The deadline covers the request line + headers + body of
        THIS request. Trickled bytes never extend it because every recv is
        bounded by the remaining time (see _DeadlineReader). When it fires
        while reading the request line/headers, the base class catches the
        TimeoutError and closes the connection (thread released); when it
        fires during the body read, _read_json_body maps it to a 408.
        The request line + headers use the shorter header
        deadline; parse_request switches to the TOTAL deadline for the body.
        After an error response that closes the connection with
        request bytes possibly still in flight, _linger_close() half-closes and
        discards a bounded amount of input (never after a deadline timeout).
        """
        reader = self.rfile
        if isinstance(reader, _DeadlineReader):
            reader.reset_deadline()
        self._headers_parsed = False
        self._body_consumed = False
        super().handle_one_request()
        if self.close_connection and self._needs_linger():
            self._linger_close()

    def parse_request(self) -> bool:
        """Parse request line + headers, then open the body phase."""
        ok = super().parse_request()
        if ok and self.request_version == "HTTP/0.9":
            # HTTP/0.9 responses carry no headers (no CSP / nosniff / close):
            # refuse the protocol instead of serving header-less responses.
            self.send_error(int(HTTPStatus.BAD_REQUEST))
            return False
        if ok:
            self._headers_parsed = True
            reader = self.rfile
            if isinstance(reader, _DeadlineReader):
                reader.begin_body_phase()
        return ok

    # --- Lingering close ---------------------------------------------------------

    def _declared_body_length(self) -> int:
        """Declared Content-Length of the current request (0 if absent/invalid)."""
        if not self._headers_parsed:
            return 0
        values = self.headers.get_all("Content-Length") or []
        if len(values) != 1:
            return 0
        raw = values[0].strip()
        if not _CONTENT_LENGTH_RE.fullmatch(raw):
            return 0
        return int(raw)

    def _needs_linger(self) -> bool:
        reader = self.rfile
        if not isinstance(reader, _DeadlineReader):
            return False
        if reader.deadline_exceeded or reader.at_eof:
            return False  # never extend a timed-out (slowloris) connection
        if reader.has_buffered_input:
            return True
        if not self._headers_parsed or self._body_consumed:
            return False
        if self.headers.get_all("Transfer-Encoding"):
            return True
        return self._declared_body_length() > 0

    def _linger_close(self) -> None:
        """Half-close (FIN after the complete response), then bounded discard.

        Closing a socket with unread input makes the kernel send RST, which can
        destroy the just-sent error response before the client reads it
        (WinError 10053/10054 on Windows clients). Sending FIN first and then
        discarding input until the client closes, the byte cap or the grace
        deadline lets the client read the status. Bounded in bytes and time;
        close_connection stays True, so no discarded byte is ever parsed.
        """
        reader = self.rfile
        if not isinstance(reader, _DeadlineReader):
            return
        try:
            self.wfile.flush()
        except OSError:
            return
        try:
            self.connection.shutdown(socket.SHUT_WR)
        except OSError:
            return
        cap = min(
            max(self._declared_body_length(), LINGER_MIN_DISCARD_BYTES),
            OVERSIZE_DRAIN_MAX_BYTES,
        )
        reader.discard_bounded(cap, OVERSIZE_DRAIN_GRACE_SECONDS)

    # --- JSON error pages with security headers ---------------------------------

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Replace the stdlib HTML error page with the JSON/security-header path.

        Used by BaseHTTPRequestHandler for malformed request lines (400),
        over-long lines/headers (414/431), unsupported versions (505) and
        unsupported methods (501). The stdlib message (which may echo request
        data) is not reflected; a fixed reason phrase is used instead.
        """
        try:
            reason = HTTPStatus(code).phrase
        except ValueError:
            reason = "Error"
        error_type = "".join(part.capitalize() for part in reason.replace("-", " ").split())
        payload = json.dumps(
            {"error": reason, "error_type": error_type}, sort_keys=True
        ).encode("utf-8")
        extra = {"Cache-Control": "no-store"}
        if code == int(HTTPStatus.NOT_IMPLEMENTED):
            extra["Allow"] = "GET, POST"
        self.close_connection = True
        if self.request_version == "HTTP/0.9":
            # Malformed/0.9 request lines: still answer with a status line and
            # the security headers (the stdlib would emit a bare body).
            self.request_version = "HTTP/1.1"
        if self.command == "HEAD":
            # Headers only (RFC 9110 §9.3.2), with the declared length.
            self._send_bytes(
                code, "application/json; charset=utf-8", payload,
                extra_headers=extra, include_body=False,
            )
        else:
            self._send_bytes(code, "application/json; charset=utf-8", payload, extra_headers=extra)

    @property
    def _srv(self) -> PQSentinelServer:
        return cast(PQSentinelServer, self.server)

    # --- response helpers ----------------------------------------------------

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
        include_body: bool = True,
    ) -> None:
        # On ANY error response, close the connection so unread
        # or rejected body bytes are NEVER reparsed as a new request.
        if status >= 400:
            self.close_connection = True
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            # No cross-origin reads/embedding of API or console responses.
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            if status >= 400:
                self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if include_body:
                self.wfile.write(body)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError):
            # Client disconnected mid-response; suppress traceback storm.
            self.close_connection = True

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        hdrs = {"Cache-Control": "no-store"}
        if extra_headers:
            hdrs.update(extra_headers)
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw, extra_headers=hdrs)

    def _send_error_json(
        self,
        status: int,
        error: str,
        error_type: str,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._send_json(
            status,
            {"error": error, "error_type": error_type},
            extra_headers=extra_headers,
        )

    # --- Host / authority validation -------------------------------------------

    def _allowed_hosts(self) -> set[str]:
        srv = self._srv
        bound_host = str(srv.server_address[0]).strip().lower()
        allowed = {"localhost"}
        # Wildcard bind addresses are not valid Host values.
        if bound_host not in ("0.0.0.0", "::"):
            allowed.add(bound_host)
        if bound_host in ("127.0.0.1", "::1", "0.0.0.0", "::"):
            allowed.update({"127.0.0.1", "::1"})
        return allowed

    def _validate_host_and_authority(self, parsed: Any) -> None:
        """Validate Host header and absolute-form authority.

        Rejects foreign Host headers and absolute-form request-targets whose
        authority does not match the bound host/localhost + actual port —
        closing the DNS-rebinding enabler. In addition:
        - an HTTP/1.1 request with NO Host header -> 400 (RFC 9112 §3.2;
          HTTP/1.0 requests may still omit it);
        - duplicate Host headers -> 400 (removes the first-wins vs
          last-wins proxy differential);
        - a Host port, when present, must equal the bound port.
        """
        srv = self._srv
        bound_port = int(srv.server_address[1])
        allowed = self._allowed_hosts()

        host_headers = self.headers.get_all("Host") or []
        if self.request_version == "HTTP/1.1":
            if not host_headers:
                raise _BadRequestError("Missing required Host header")
            if len(host_headers) > 1:
                raise _BadRequestError("Duplicate Host headers are not allowed")
        if host_headers:
            host_only, host_port = _split_host_port(host_headers[0])
            if host_only.lower() not in allowed:
                raise _ForbiddenError("Host header is not allowed for this server")
            if host_port is not None and host_port != bound_port:
                raise _ForbiddenError("Host header port does not match this server")

        if parsed.netloc:
            authority_host = (parsed.hostname or "").lower()
            if authority_host not in allowed:
                raise _ForbiddenError("Request-target authority is not allowed for this server")
            try:
                authority_port = parsed.port
            except ValueError as exc:
                raise _BadRequestError("Invalid port in request-target authority") from exc
            if authority_port is not None and authority_port != bound_port:
                raise _ForbiddenError("Request-target port does not match this server")

    # --- Authn + admin authz + rate limiting ----------------------------------

    def _client_key(self) -> str:
        """Client identity for rate limiting: IP only (not IP:port).

        Keying on IP:port would let an
        attacker bypass the lockout by simply reconnecting (new ephemeral
        port each time), and spoofed forwarding headers are never consulted.
        """
        return str(self.client_address[0])

    def _extract_credential(self) -> str | None:
        """Extract the presented bearer credential (normalized), or None.

        A wrong Authorization scheme falls back
        to X-PQEnv-Token (both carry the same secret); empty values
        count as absent. Duplicate Authorization
        or X-PQEnv-Token headers, or a bearer value that CONFLICTS with the
        X-PQEnv-Token value, are rejected (400) instead of first-wins — removes
        the proxy/first-vs-last differential.
        """
        auth_headers = self.headers.get_all("Authorization") or []
        x_headers = self.headers.get_all("X-PQEnv-Token") or []
        if len(auth_headers) > 1 or len(x_headers) > 1:
            raise _BadRequestError("Duplicate credential headers are not allowed")
        bearer: str | None = None
        if auth_headers:
            parts = auth_headers[0].split(None, 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                bearer = parts[1].strip()
        x_tok = x_headers[0].strip() if x_headers else None
        if bearer and x_tok and not hmac.compare_digest(
            bearer.encode("utf-8"), x_tok.encode("utf-8")
        ):
            raise _BadRequestError("Conflicting credential headers are not allowed")
        candidate = bearer if bearer is not None else x_tok
        if not candidate:
            return None
        return candidate

    def _is_authorized(self, candidate: str | None) -> bool:
        if candidate is None:
            return False
        expected = self._srv.token.encode("utf-8")
        return hmac.compare_digest(candidate.encode("utf-8"), expected)

    def _append_audit_event(self, route_id: str, action: str, outcome: str, detail: str) -> None:
        """Best-effort append to an internal audit route (never blocks the request)."""
        try:
            with self._srv.store._lock, immediate_transaction(self._srv.store._conn):
                AuditLedger.append_event_in_tx(
                    self._srv.store._conn,
                    route_id=route_id,
                    action=action[:64],
                    outcome=outcome[:64],
                    epoch=0,
                    msg_id_hex="",
                    suite_id=0,
                    detail_hash=hash_detail(detail[:256]),
                    ts_utc=int(time.time()),
                    max_events_per_route=10000,
                )
        except Exception:
            logger.debug("Security audit event append failed (non-fatal)", exc_info=True)

    def _audit_security_event(self, action: str, outcome: str, detail: str) -> None:
        """Audit a high-volume security event through the noise throttle.

        Used for unauthenticated/unauthorized failures and lockout transitions
        (route `_http_security`). At most one event per (action, client) per
        window plus a global cap is written; suppressed occurrences are counted
        and carried into the detail of the next admitted event. Each failed
        request therefore no longer costs an IMMEDIATE SQLite transaction, and
        the route quota cannot be exhausted at request rate.
        """
        admit, suppressed = self._srv.audit_noise_throttle.admit(f"{action}|{detail}")
        if not admit:
            return
        self._append_audit_event(
            AUDIT_ROUTE_SECURITY, action, outcome, f"{detail} suppressed_before={suppressed}"
        )

    def _audit_admin_event(self, action: str, outcome: str, detail: str) -> None:
        """Audit a privileged admin action on its own route.

        Admin actions (KEYGEN, ARCHIVE_READ, KILLSWITCH_ARCHIVE_OPT_IN) can only
        be triggered with BOTH tokens and are written unthrottled to
        `_http_admin`, which unauthenticated noise can never reach.
        """
        self._append_audit_event(AUDIT_ROUTE_ADMIN, action, outcome, detail)

    def _is_admin_authorized(self) -> bool:
        """Separate constant-time admin token check via X-PQEnv-Admin-Token."""
        admin_token = self._srv.admin_token
        if admin_token is None:
            raise _AdminDisabledError("Admin routes are disabled (no admin_token configured)")
        candidates = self.headers.get_all(ADMIN_TOKEN_HEADER) or []
        if len(candidates) > 1:
            raise _BadRequestError("Duplicate admin token headers are not allowed")
        candidate = candidates[0] if candidates else None
        if not candidate:
            return False
        return hmac.compare_digest(candidate.strip().encode("utf-8"), admin_token.encode("utf-8"))

    def _require_admin(self) -> None:
        """Admin-token check with oracle-free guess throttling.

        The per-IP admin lockout is checked BEFORE the admin token is verified,
        so during a lockout the correct admin token is refused as well (429)
        and a guesser learns nothing from the status code. Only presented but
        WRONG admin tokens count as guesses; a missing header does not (a
        console user without an admin token is not locked out by clicking).
        """
        if self._srv.admin_token is None:
            raise _AdminDisabledError("Admin routes are disabled (no admin_token configured)")
        client = self._client_key()
        limiter = self._srv.admin_rate_limiter
        if limiter.is_aggregate_locked_out(client):
            raise _RateLimitedError(
                "Admin token lockout active", retry_after=limiter.aggregate_retry_after(client)
            )
        if self._is_admin_authorized():
            return
        presented = bool((self.headers.get(ADMIN_TOKEN_HEADER) or "").strip())
        self._audit_security_event("HTTP_ADMIN_AUTH", "REJECTED", client)
        if presented and limiter.record_aggregate_failure(client):
            logger.warning("Admin token lockout triggered for client %s", client)
            self._audit_security_event("ADMIN_AUTH_LOCKOUT", "REJECTED", client)
            raise _RateLimitedError(
                "Admin token lockout active", retry_after=limiter.aggregate_retry_after(client)
            )
        raise _AdminRequiredError("Admin token required for this route")

    def _require_auth(self, path: str) -> None:
        """Authn + admin authz + TWO-TIER rate limiting.

        Flow (the aggregate tier is checked ONLY
        after credential verification has FAILED, never before valid-credential
        verification, so the correct credential always returns 200):

        1. tier-1 precheck: if this credential's bucket is locked -> 429;
        2. verify the candidate (constant-time);
        3. valid -> allow and clear ONLY the relevant credential bucket (the
           aggregate per-IP counter is deliberately NOT cleared here);
        4. invalid -> record a tier-1 failure AND an aggregate per-IP failure,
           then 429 if either lockout is active, otherwise 401.

        With `strict_auth_lockout=True` (opt-in)
        the aggregate lockout is ALSO checked before verification, so the
        correct token is refused during a lockout (no success oracle; trades
        the correct-token availability guarantee for brute-force resistance). Admin
        routes additionally pass `_require_admin` (throttled, oracle-free).

        Only the KEYED HASH of the attempted credential reaches the limiter —
        the raw credential is never stored or logged. Public routes skip auth
        entirely. Admin routes require BOTH the normal bearer token AND the
        separate admin token; when admin_token is unset they are disabled
        (503), never implicitly authorized by the bearer token.
        """
        if path in PUBLIC_ROUTES:
            return

        client = self._client_key()
        candidate = self._extract_credential()
        cred_hash = self._srv.hash_credential(candidate)
        limiter = self._srv.rate_limiter

        # Tier-1 precheck — per-credential bucket only, BEFORE verification.
        if limiter.is_locked_out(client, cred_hash):
            raise _RateLimitedError("Auth lockout active for this credential")
        if self._srv.strict_auth_lockout and limiter.is_aggregate_locked_out(client):
            raise _RateLimitedError(
                "Auth lockout active", retry_after=limiter.aggregate_retry_after(client)
            )

        if self._is_authorized(candidate):
            # Valid credential: allow. Clear ONLY the relevant tier-1 bucket;
            # the aggregate tier is never checked on this path unless
            # strict_auth_lockout is enabled (checked above).
            limiter.record_success(client, cred_hash)
            if path in ADMIN_ROUTES:
                self._require_admin()
            return

        # Invalid credential: record BOTH tiers, then decide 429 vs 401.
        cred_triggered = limiter.record_failure(client, cred_hash)
        agg_triggered = limiter.record_aggregate_failure(client)
        if cred_triggered or agg_triggered:
            logger.warning("Auth lockout triggered for client %s", client)
            self._audit_security_event("AUTH_LOCKOUT", "REJECTED", client)
        self._audit_security_event("HTTP_AUTH", "REJECTED", client)
        # The aggregate lockout is checked here — after verification has
        # failed (correct-token availability preserved in the default mode).
        if (
            cred_triggered
            or agg_triggered
            or limiter.is_locked_out(client, cred_hash)
            or limiter.is_aggregate_locked_out(client)
        ):
            raise _RateLimitedError("Auth lockout active")
        raise _UnauthorizedError("Unauthorized")

    # --- Strict HTTP framing ----------------------------------------------------

    def _read_json_body(self) -> dict[str, Any]:
        """Read and parse the JSON request body with strict framing rules.

        Rejects ALL Transfer-Encoding values (including identity and
        chunked), duplicate Content-Length, non-[0-9]+ Content-Length, and
        missing Content-Length on POST (411). On any framing error the
        connection is closed (see _send_bytes) so leftover bytes are never
        reparsed.
        """
        # Reject EVERY Transfer-Encoding (RFC 9112 §6.1; identity/chunked alike).
        transfer_encodings = self.headers.get_all("Transfer-Encoding")
        if transfer_encodings:
            raise _BadRequestError("Transfer-Encoding is not supported")

        content_lengths = self.headers.get_all("Content-Length")
        if not content_lengths:
            # Missing Content-Length on POST -> 411 Length Required.
            raise _LengthRequiredError("Content-Length header is required")
        if len(content_lengths) > 1:
            # Duplicate Content-Length -> 400 (request smuggling).
            raise _BadRequestError("Duplicate Content-Length headers are not allowed")

        raw_len = content_lengths[0].strip()
        if not _CONTENT_LENGTH_RE.fullmatch(raw_len):
            # Strict [0-9]+ fullmatch — rejects +5, -0, 5.5, 0x10, 1e3, ""
            raise _BadRequestError("Invalid Content-Length header")
        length = int(raw_len)
        if length > MAX_REQUEST_BODY_BYTES:
            raise _PayloadTooLargeError(
                f"Request body exceeds {MAX_REQUEST_BODY_BYTES} byte limit"
            )
        if length == 0:
            return {}
        try:
            raw = self.rfile.read(length)
            self._body_consumed = True
        except _DeadlineExceeded as exc:
            # The TOTAL per-request read deadline fired during the
            # body read — answer 408 and close (status >= 400 closes), never
            # pin the thread while the client keeps trickling bytes.
            raise _RequestTimeoutError(
                "Total per-request read deadline exceeded while reading the body"
            ) from exc
        if len(raw) != length:
            raise _BadRequestError("Truncated HTTP request body")
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _BadRequestError("Malformed JSON request body") from exc
        except RecursionError as exc:
            # Extremely deep nesting that even json.loads refuses — fail closed.
            raise _BadRequestError("Malformed JSON request body (excessive nesting)") from exc
        if not isinstance(parsed, dict):
            raise _BadRequestError("JSON request body must be an object")

        # Reject ANY request containing private-key fields;
        # excessive nesting fails closed.
        private_field = _find_private_key_field(parsed)
        if private_field is not None:
            if private_field == _DEPTH_LIMIT_SENTINEL:
                raise _ForbiddenError(
                    "Request body nesting exceeds the safe scan depth (fail closed); "
                    "private-key material can never transit the HTTP API"
                )
            raise _ForbiddenError(
                f"Private key material is not accepted via the HTTP API (field {private_field!r}); "
                "use server-held key IDs"
            )
        return parsed

    def _reject_body_on_bodyless_request(self) -> None:
        """GET (and other body-less verbs) must not carry a body.

        If a GET with Content-Length != 0 or any Transfer-Encoding were
        answered, its body would stay in the buffer and be parsed as a
        SECOND request on the same keep-alive connection (CL.0 / TE.0 desync).
        Such requests are rejected with 400 + Connection: close (exactly one
        response); the unread bytes are discarded by the lingering close and
        never parsed. `Content-Length: 0` stays allowed.
        """
        if self.headers.get_all("Transfer-Encoding"):
            raise _BadRequestError("Transfer-Encoding is not allowed on this method")
        content_lengths = self.headers.get_all("Content-Length") or []
        if len(content_lengths) > 1:
            raise _BadRequestError("Duplicate Content-Length headers are not allowed")
        if content_lengths and content_lengths[0].strip() != "0":
            raise _BadRequestError("A request body is not allowed on this method")

    @staticmethod
    def _require_str(
        body: dict[str, Any], field: str, *, max_len: int = 4096, allow_empty: bool = False
    ) -> str:
        """Typed string field (missing/null/non-string -> 400, never "None")."""
        raw = body.get(field)
        if not isinstance(raw, str):
            raise _BadRequestError(f"Field {field!r} must be a string")
        value = raw.strip()
        if not value and not allow_empty:
            raise _BadRequestError(f"Field {field!r} is required")
        if len(value) > max_len:
            raise _BadRequestError(f"Field {field!r} exceeds {max_len} characters")
        return value

    @staticmethod
    def _optional_str(body: dict[str, Any], field: str, default: str, *, max_len: int = 4096) -> str:
        """Optional string field; absent -> default; null/non-string -> 400.

        Explicit JSON null is rejected (pre-fix it was coerced to the string "None").
        """
        if field not in body:
            return default
        raw = body[field]
        if not isinstance(raw, str):
            raise _BadRequestError(f"Field {field!r} must be a string")
        if len(raw) > max_len:
            raise _BadRequestError(f"Field {field!r} exceeds {max_len} characters")
        return raw.strip() or default

    # --- Scan target resolution -------------------------------------------------

    def _resolve_scan_target(self, target_raw: Any) -> Path:
        """Resolve a scan target within the REQUIRED scan_root.

        - scan_root is REQUIRED on the server (create_server raises if None).
        - UNC (\\\\host\\share, //host/share) and device (\\\\?\\, \\\\.\\)
          targets are rejected BEFORE any resolve()/exists() call, preventing
          outbound SMB contact from the server host.
        - Target confinement via resolve() + is_relative_to is preserved;
          recursive junction safety is handled by posture.scan_path.
        """
        if target_raw is None:
            target_str = "."
        elif isinstance(target_raw, str):
            target_str = target_raw.strip() or "."
        else:
            raise _BadRequestError("Field 'target' must be a string")
        if "\x00" in target_str:
            raise _BadRequestError("Scan target contains invalid NUL byte")

        # Reject UNC and device path forms BEFORE resolve() (no SMB contact).
        # Device prefixes are checked FIRST (they also start with
        # the UNC prefix, which would make the device branch unreachable).
        if target_str.startswith(("\\\\?\\", "\\\\.\\", "//?/", "//./")):
            raise _ForbiddenError("Device scan targets are not allowed")
        if target_str.startswith(("\\\\", "//")):
            raise _ForbiddenError("UNC scan targets are not allowed")
        # Drive-relative paths (C:foo) can escape confinement on Windows.
        if len(target_str) >= 2 and target_str[1] == ":" and target_str[2:3] not in ("", "\\", "/"):
            raise _ForbiddenError("Drive-relative scan targets are not allowed")

        scan_root = self._srv.scan_root
        cand = Path(target_str)
        resolved = cand.resolve() if cand.is_absolute() else (scan_root / cand).resolve()
        if not resolved.is_relative_to(scan_root):
            raise _ForbiddenError("Scan target escapes configured scan_root")
        return resolved

    # --- request-target parsing ------------------------------------------------

    def _parse_request_target(self) -> tuple[Any, str, dict[str, list[str]]]:
        """Parse the request target; urlsplit ValueError -> 400."""
        try:
            parsed = urlsplit(self.path)
        except ValueError as exc:
            raise _BadRequestError("Malformed request target") from exc
        path = parsed.path
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")
        query = parse_qs(parsed.query)
        return parsed, path, query

    # --- GET ------------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        try:
            # Framing first — a GET never carries a body.
            self._reject_body_on_bodyless_request()
            parsed, path, query = self._parse_request_target()
            self._validate_host_and_authority(parsed)
            self._require_auth(path)

            if path == "/":
                html_doc = render_console_html().encode("utf-8")
                self._send_bytes(
                    int(HTTPStatus.OK),
                    "text/html; charset=utf-8",
                    html_doc,
                    extra_headers={
                        # script-src 'self' — NO 'unsafe-inline'.
                        # Console JS is served from the same-origin /console.js route.
                        # Styles come from same-origin /console.css;
                        # no 'unsafe-inline' anywhere in the policy.
                        "Content-Security-Policy": CONSOLE_CSP,
                        "Cache-Control": "no-store",
                    },
                )
                return

            if path == CONSOLE_CSS_ROUTE:
                # Same-origin stylesheet (public, static, no secrets).
                self._send_bytes(
                    int(HTTPStatus.OK),
                    "text/css; charset=utf-8",
                    render_console_css().encode("utf-8"),
                    extra_headers={
                        "Content-Security-Policy": "default-src 'none'",
                        "Cache-Control": "no-store",
                    },
                )
                return

            if path == CONSOLE_JS_ROUTE:
                # Same-origin external console script (public, static,
                # contains no secrets — same exposure as the HTML page itself).
                js_doc = render_console_js().encode("utf-8")
                self._send_bytes(
                    int(HTTPStatus.OK),
                    "application/javascript; charset=utf-8",
                    js_doc,
                    extra_headers={
                        "Content-Security-Policy": "default-src 'none'",
                        "Cache-Control": "no-store",
                    },
                )
                return

            if path == "/api/v1/health":
                suites_info = [
                    {
                        "suite_id": int(spec.suite_id),
                        "suite_id_hex": f"0x{int(spec.suite_id):04x}",
                        "name": spec.name,
                        "is_hybrid": spec.is_hybrid,
                        "pq_kem": spec.pq_kem,
                        "classical_kem": spec.classical_kem,
                        "pq_sig": spec.pq_sig,
                        "classical_sig": spec.classical_sig,
                        "kdf_hash": spec.kdf_hash,
                        "aead": spec.aead,
                        "signature_security_claim": spec.signature_security_claim,
                    }
                    for spec in SUITE_BY_ID.values()
                ]
                self._send_json(
                    int(HTTPStatus.OK),
                    {
                        "status": "ok",
                        "service": "pq-sentinel",
                        "version": SERVICE_VERSION,
                        "epistemic_banner": DEFAULT_BANNER_NOTE,
                        "scan_root_confined": True,
                        "tls_probe_enabled": bool(self._srv.tls_allowlist),
                        "admin_routes_enabled": self._srv.admin_token is not None,
                        "suites": suites_info,
                        "profiles": sorted(SUPPORTED_PROFILES),
                    },
                )
                return

            if path == "/api/v1/routes":
                with self._srv.store._lock:
                    rows = self._srv.store._conn.execute(
                        """
                        SELECT route_id, sender_id, recipient_id, expected_context,
                               status, active_epoch, policy_json, updated_at,
                               admin_key_id, admin_pub_json
                        FROM routes
                        ORDER BY route_id ASC
                        """
                    ).fetchall()
                    routes = [_route_to_dict(AdmissionStore._row_to_route(r)) for r in rows]
                self._send_json(int(HTTPStatus.OK), {"routes": routes})
                return

            if path == "/api/v1/inbox":
                route_id = (query.get("route_id") or [""])[0].strip()
                if not route_id:
                    raise _BadRequestError("Query parameter 'route_id' is required")
                after_seq = int((query.get("after_seq") or ["0"])[0])
                limit = max(1, min(1000, int((query.get("limit") or ["100"])[0])))
                records = self._srv.store.poll_inbox(route_id, after_seq=after_seq, limit=limit)
                items = [
                    {
                        "seq": rec.seq,
                        "route_id": rec.route_id,
                        "msg_id_hex": rec.msg_id_hex,
                        "sender_id": rec.sender_id,
                        "suite_id": rec.suite_id,
                        "issued_at": rec.issued_at,
                        "expires_at": rec.expires_at,
                        "payload_sha3": rec.payload_sha3,
                        "payload_b64": _encode_b64(rec.payload),
                        "admitted_at": rec.admitted_at,
                    }
                    for rec in records
                ]
                self._send_json(int(HTTPStatus.OK), {"records": items})
                return

            if path == "/api/v1/quarantine":
                route_id = (query.get("route_id") or [""])[0].strip()
                after_seq = int((query.get("after_seq") or ["0"])[0])
                limit = max(1, min(1000, int((query.get("limit") or ["100"])[0])))
                if route_id:
                    entries = [
                        _quarantine_to_dict(q)
                        for q in self._srv.store.list_quarantine(
                            route_id, after_seq=after_seq, limit=limit
                        )
                    ]
                else:
                    with self._srv.store._lock:
                        rows = self._srv.store._conn.execute(
                            """
                            SELECT seq, route_id, msg_id_hex, original_sha3, conflicting_sha3, recorded_at
                            FROM quarantine
                            WHERE seq > ?
                            ORDER BY seq ASC
                            LIMIT ?
                            """,
                            (after_seq, limit),
                        ).fetchall()
                        entries = [
                            {
                                "seq": int(r["seq"]),
                                "route_id": str(r["route_id"]),
                                "msg_id_hex": str(r["msg_id_hex"]),
                                "original_sha3": str(r["original_sha3"]),
                                "conflicting_sha3": str(r["conflicting_sha3"]),
                                "recorded_at": int(r["recorded_at"]),
                            }
                            for r in rows
                        ]
                self._send_json(int(HTTPStatus.OK), {"entries": entries})
                return

            if path == "/api/v1/audit/verify":
                route_filter_raw = (query.get("route_id") or [""])[0].strip()
                route_filter = route_filter_raw or None
                limit = max(1, min(500, int((query.get("limit") or ["50"])[0])))
                status, verified_age = self._srv.verify_chain_bounded()
                events = [
                    {
                        "seq": ev.seq,
                        "ts_utc": ev.ts_utc,
                        "route_id": ev.route_id,
                        "action": ev.action,
                        "outcome": ev.outcome,
                        "epoch": ev.epoch,
                        "msg_id_hex": ev.msg_id_hex,
                        "suite_id": ev.suite_id,
                        "detail_hash": ev.detail_hash,
                        "prev_hash": ev.prev_hash,
                        "entry_hash": ev.entry_hash,
                    }
                    for ev in self._srv.audit.list_events(route_id=route_filter, limit=limit)
                ]
                invalid_counters = [
                    {
                        "route_id": c.route_id,
                        "reason_bucket": c.reason_bucket,
                        "count": c.count,
                        "last_ts": c.last_ts,
                    }
                    for c in self._srv.audit.list_invalid_counters(route_id=route_filter)
                ]
                rollups = [
                    {
                        "route_id": r.route_id,
                        "action": r.action,
                        "outcome": r.outcome,
                        "count": r.count,
                        "last_ts": r.last_ts,
                    }
                    for r in self._srv.audit.list_rollups(route_id=route_filter)
                ]
                self._send_json(
                    int(HTTPStatus.OK),
                    {
                        "chain_status": {
                            "valid": status.valid,
                            "total_events": status.total_events,
                            "head_seq": status.head_seq,
                            "head_hash": status.head_hash,
                            "error": status.error,
                            # Additive fields; chain status may be served
                            # from a cache at most AUDIT_VERIFY_CACHE_SECONDS old.
                            "verified_age_seconds": round(verified_age, 3),
                            "max_cache_seconds": AUDIT_VERIFY_CACHE_SECONDS,
                        },
                        "events": events,
                        "invalid_counters": invalid_counters,
                        "rollups": rollups,
                    },
                )
                return

            raise _NotFoundError(path)
        except Exception as exc:
            self._send_mapped_error(exc)

    def _send_mapped_error(self, exc: Exception) -> None:
        """Send the JSON error for `exc` (status, safe message, typed headers).

        The connection is always closed for errors (status >= 400); request
        bytes still in flight are handled by the lingering close in
        handle_one_request.
        """
        code, msg, etype = _map_exception(exc)
        extra: dict[str, str] = {}
        if isinstance(exc, _UnauthorizedError):
            extra["WWW-Authenticate"] = 'Bearer realm="pq-sentinel"'
        elif isinstance(exc, _RateLimitedError):
            extra["Retry-After"] = str(exc.retry_after)
        elif isinstance(exc, _ServiceBusyError):
            extra["Retry-After"] = "5"
        elif isinstance(exc, _MethodNotAllowedError):
            extra["Allow"] = "GET"
        self._send_error_json(code, msg, etype, extra_headers=extra or None)

    # --- POST -----------------------------------------------------------------

    def do_POST(self) -> None:  # noqa: N802
        try:
            parsed, path, _query = self._parse_request_target()
            self._validate_host_and_authority(parsed)
            if path in PUBLIC_ROUTES:
                # Public routes are GET-only; refuse BEFORE reading,
                # parsing or filtering any unauthenticated body.
                raise _MethodNotAllowedError(path)
            self._require_auth(path)
            body = self._read_json_body()

            if path == "/api/v1/posture/scan":
                profile = validate_profile(
                    self._optional_str(body, "profile", "nsa-pp-26-4956", max_len=64)
                )
                target = self._resolve_scan_target(body.get("target"))
                if not target.exists():
                    raise FileNotFoundError(f"Scan target does not exist: {target}")
                # scan_path re-validates confinement per file and skips
                # reparse points during recursive walks (junction safety).
                report = scan_path(target, profile=profile, confine_to=self._srv.scan_root)
                cbom = export_cyclonedx_cbom(report)
                # Absolute server paths in findings and the CBOM are returned
                # unchanged (deliberate: the operator needs them to locate
                # findings); every finding ID, including the scanner's SCAN-* and
                # *-UNPARSEABLE IDs, is passed through unfiltered.
                self._send_json(int(HTTPStatus.OK), {"report": report.to_dict(), "cbom": cbom})
                return

            if path == "/api/v1/tls/probe":
                self._handle_tls_probe(body)
                return

            if path == "/api/v1/envelope/keygen":
                self._handle_keygen(body)
                return

            if path == "/api/v1/admin/keys":
                keys = self._srv.key_registry.list_public_keys()
                self._send_json(
                    int(HTTPStatus.OK),
                    {
                        "keys": keys,
                        "note": (
                            "In-memory server-held registry; private keys never leave the "
                            "server. Persistence across restarts is a documented deployment "
                            "blocker."
                        ),
                    },
                )
                return

            if path == "/api/v1/envelope/seal":
                self._handle_seal(body)
                return

            if path == "/api/v1/envelope/inspect":
                env = _decode_b64(body.get("envelope_b64"), "envelope_b64")
                info = inspect_envelope(env)
                self._send_json(int(HTTPStatus.OK), {"info": _envelope_info_to_dict(info)})
                return

            if path == "/api/v1/envelope/open":
                self._handle_open(body)
                return

            if path == "/api/v1/routes/provision":
                self._handle_provision(body)
                return

            if path in ("/api/v1/routes/suspend", "/api/v1/routes/resume"):
                suspend = path.endswith("/suspend")
                route_id = self._require_str(body, "route_id", max_len=256)
                reason = self._optional_str(
                    body, "reason", "operator-suspend" if suspend else "operator-resume", max_len=512
                )
                if suspend:
                    self._srv.store.suspend_route(route_id, reason)
                else:
                    self._srv.store.resume_route(route_id, reason)
                updated_route = self._srv.store.get_route(route_id)
                if updated_route is None:  # was `assert` (stripped under -O)
                    raise AdmissionError("Route disappeared during update")
                self._send_json(int(HTTPStatus.OK), {"route": _route_to_dict(updated_route)})
                return

            if path == "/api/v1/admit":
                self._handle_admit(body)
                return

            if path == "/api/v1/policy/apply":
                self._handle_policy_apply(body)
                return

            if path == "/api/v1/policy/killswitch":
                self._handle_killswitch(body)
                return

            if path == "/api/v1/queue/demo":
                # Stable API: keep the exact call shape
                # run_adversarial_queue_demo() and QueueDemoReport.to_dict().
                queue_report = run_adversarial_queue_demo()
                self._send_json(int(HTTPStatus.OK), queue_report.to_dict())
                return

            raise _NotFoundError(path)
        except Exception as exc:
            # Includes 413: the response is sent first; the unread oversized
            # body is then handled by the lingering close (FIN, then bounded
            # discard) in handle_one_request.
            self._send_mapped_error(exc)

    # --- POST route handlers ----------------------------------------------------

    def _load_route_or_400(self, route_id: str) -> RouteRecord:
        """Load a route record; fail closed with a typed error if unknown."""
        if not route_id:
            raise _BadRequestError("Field 'route_id' is required")
        route = self._srv.store.get_route(route_id)
        if route is None:
            raise AdmissionError(f"Unknown route {route_id!r}")
        return route

    def _require_key_id(self, body: dict[str, Any], field: str) -> str:
        raw = body.get(field)
        if not isinstance(raw, str) or not raw.strip():
            raise _BadRequestError(f"Field {field!r} must be a non-empty server-held key ID")
        return raw.strip()

    def _handle_keygen(self, body: dict[str, Any]) -> None:
        """Admin-only key generation: stores private material SERVER-SIDE.

        Returns PUBLIC keys and key IDs only. Private keys never leave the
        registry.
        """
        suite_spec = _parse_suite_field(
            body.get("suite", SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519), "suite"
        )
        registry = self._srv.key_registry
        sender_kp = registry.generate_signing_keypair(suite_spec)
        recipient_kp = registry.generate_encryption_keypair(suite_spec)
        admin_kp = registry.generate_signing_keypair(suite_spec)
        self._audit_admin_event("KEYGEN", "ACCEPTED", f"suite=0x{int(suite_spec.suite_id):04x}")
        self._send_json(
            int(HTTPStatus.OK),
            {
                "suite_id": int(suite_spec.suite_id),
                "suite_id_hex": f"0x{int(suite_spec.suite_id):04x}",
                "suite_name": suite_spec.name,
                "signing_key_id": sender_kp.key_id_hex,
                "signing_public": sender_kp.public.to_dict(),
                "encryption_key_id": recipient_kp.key_id_hex,
                "encryption_public": recipient_kp.public.to_dict(),
                "admin_key_id": admin_kp.key_id_hex,
                "admin_public": admin_kp.public.to_dict(),
                "note": (
                    "Private keys are held in the server's in-memory registry and are "
                    "NEVER returned. Registry persistence across restarts and production "
                    "key custody remain deployment blockers."
                ),
            },
        )

    def _handle_seal(self, body: dict[str, Any]) -> None:
        """Seal using SERVER-HELD keys and STORE-SOURCED policy.

        Policy and expected_context come from the AdmissionStore route record —
        never from request-body policy JSON and never PeerPolicy.default().
        """
        route_id = self._require_str(body, "route_id", max_len=256)
        route = self._load_route_or_400(route_id)
        sender_key_id = self._require_key_id(body, "sender_key_id")
        recipient_key_id = self._require_key_id(body, "recipient_key_id")

        registry = self._srv.key_registry
        sender_key = registry.get_signing_keypair(sender_key_id)
        recipient_pub = registry.get_encryption_public(recipient_key_id)

        # Context and policy are sourced from the STORE route record.
        context = route.expected_context
        policy = route.policy

        if "plaintext_b64" in body and body["plaintext_b64"] is not None:
            plaintext = _decode_b64(body["plaintext_b64"], "plaintext_b64")
        elif "plaintext" in body and isinstance(body["plaintext"], str):
            plaintext = body["plaintext"].encode("utf-8")
        else:
            raise _BadRequestError("Provide 'plaintext' (UTF-8) or 'plaintext_b64'")

        env = seal_envelope(
            plaintext,
            sender=sender_key,
            recipient=recipient_pub,
            context=context,
            policy=policy,
        )
        info = inspect_envelope(env)
        self._send_json(
            int(HTTPStatus.OK),
            {"envelope_b64": _encode_b64(env), "info": _envelope_info_to_dict(info)},
        )

    def _handle_open(self, body: dict[str, Any]) -> None:
        """Open using SERVER-HELD keys and STORE-SOURCED policy.

        archive_read=true requires ADMIN auth + an explicit reason, and is
        audited. Otherwise it is rejected.
        """
        route_id = self._require_str(body, "route_id", max_len=256)
        route = self._load_route_or_400(route_id)
        recipient_key_id = self._require_key_id(body, "recipient_key_id")
        sender_key_id = self._require_key_id(body, "sender_key_id")

        registry = self._srv.key_registry
        recipient_key = registry.get_encryption_keypair(recipient_key_id)
        sender_pub = registry.get_signing_public(sender_key_id)

        env = _decode_b64(body.get("envelope_b64"), "envelope_b64")

        archive_read = body.get("archive_read", False)
        if archive_read is True:
            # Archive read requires admin auth + reason + audit event.
            # Same throttled, oracle-free admin check as admin routes.
            self._require_admin()
            reason = self._optional_str(body, "reason", "", max_len=512)
            if not reason:
                raise _BadRequestError("archive_read requires an explicit 'reason'")
            self._audit_admin_event(
                "ARCHIVE_READ", "ACCEPTED", f"route={route_id} reason={reason[:128]}"
            )
            archive_read_flag = True
        elif archive_read in (False, None):
            archive_read_flag = False
        else:
            raise _BadRequestError("Field 'archive_read' must be a boolean")

        # expected_context and policy are sourced from the STORE route record.
        pt, info = open_envelope(
            env,
            recipient=recipient_key,
            sender=sender_pub,
            expected_context=route.expected_context,
            policy=route.policy,
            archive_read=archive_read_flag,
        )
        try:
            pt_utf8: str | None = pt.decode("utf-8")
        except UnicodeDecodeError:
            pt_utf8 = None
        self._send_json(
            int(HTTPStatus.OK),
            {
                "plaintext_b64": _encode_b64(pt),
                "plaintext_utf8": pt_utf8,
                "info": _envelope_info_to_dict(info),
            },
        )

    def _handle_admit(self, body: dict[str, Any]) -> None:
        """Admit using SERVER-HELD keys; the store enforces live DB policy."""
        route_id = self._require_str(body, "route_id", max_len=256)
        recipient_key_id = self._require_key_id(body, "recipient_key_id")
        sender_key_id = self._require_key_id(body, "sender_key_id")

        registry = self._srv.key_registry
        recipient_key = registry.get_encryption_keypair(recipient_key_id)
        sender_pub = registry.get_signing_public(sender_key_id)

        env = _decode_b64(body.get("envelope_b64"), "envelope_b64")

        # Caller msg_id_hex is deprecated ignored metadata; the store
        # derives dedup identity exclusively from the full 64-hex header_hash.
        msg_id_raw = body.get("msg_id_hex")
        msg_id_hex = str(msg_id_raw).strip() if msg_id_raw is not None else None

        admit_res = self._srv.store.admit_bytes(
            route_id,
            env,
            recipient_key=recipient_key,
            sender_pub=sender_pub,
            msg_id_hex=msg_id_hex or None,
        )
        epoch = admit_res.epoch
        suite_id = admit_res.suite_id
        reason = admit_res.reason
        # Rejections that happen BEFORE the
        # envelope authenticated are counter-only in the store (audit_seq is
        # None). Their reason/epoch/suite would let an unauthenticated envelope
        # author probe expected_context, the live epoch and the suite policy,
        # so the HTTP response is generic. Authenticated rejections (audit_seq
        # set) keep their detail. `audit_seq: null` is passed through as-is.
        if admit_res.audit_seq is None and admit_res.outcome in (
            AdmissionOutcome.INVALID,
            AdmissionOutcome.SUSPENDED,
        ):
            epoch = None
            suite_id = None
            reason = PREAUTH_REJECTION_REASON
        self._send_json(
            int(HTTPStatus.OK),
            {
                "outcome": admit_res.outcome.value,
                "seq": admit_res.seq,
                "msg_id_hex": admit_res.msg_id_hex,
                "audit_seq": admit_res.audit_seq,
                "epoch": epoch,
                "suite_id": suite_id,
                # Deliberately not redacted for pre-authentication rejections.
                "payload_sha3": admit_res.payload_sha3,
                "reason": reason,
            },
        )

    def _handle_provision(self, body: dict[str, Any]) -> None:
        """Admin-only route provisioning with SERVER-GENERATED key IDs.

        Takes server-generated sender/recipient/admin key IDs and loads the
        pinned admin PUBLIC key from the registry. Initial policy is built
        server-side with epoch exactly 1 and policy_id == route_id.
        """
        route_id = self._require_str(body, "route_id", max_len=256)
        if route_id.lower().startswith(RESERVED_ROUTE_PREFIX):
            # Internal audit route ids must stay distinct from routes.
            raise _BadRequestError(
                f"Route ids starting with {RESERVED_ROUTE_PREFIX!r} are reserved"
            )
        sender_key_id = self._require_key_id(body, "sender_key_id")
        recipient_key_id = self._require_key_id(body, "recipient_key_id")
        admin_key_id = self._require_key_id(body, "admin_key_id")
        if "expected_context" in body and not isinstance(body["expected_context"], str):
            raise _BadRequestError("Field 'expected_context' must be a string")
        expected_context = str(body.get("expected_context", ""))

        registry = self._srv.key_registry
        # Fail closed if any referenced key is unavailable.
        sender_pub = registry.get_signing_public(sender_key_id)
        recipient_pub = registry.get_encryption_public(recipient_key_id)
        admin_pub = registry.get_signing_public(admin_key_id)

        # Initial policy built server-side — epoch exactly 1,
        # policy_id == route_id, required_context from the route request.
        policy = PeerPolicy.default(
            policy_id=route_id,
            required_context=expected_context or None,
        )

        self._srv.store.provision_route(
            route_id=route_id,
            sender_id_hex=sender_pub.key_id_hex,
            recipient_id_hex=recipient_pub.key_id_hex,
            expected_context=expected_context,
            policy=policy,
            admin_pub=admin_pub,
        )
        created = self._srv.store.get_route(route_id)
        if created is None:  # was `assert` (stripped under -O)
            raise AdmissionError("Provisioned route could not be read back")
        self._send_json(int(HTTPStatus.CREATED), {"route": _route_to_dict(created)})

    def _handle_policy_apply(self, body: dict[str, Any]) -> None:
        """Admin-only: apply a pqenv-signed-policy-v2 bundle.

        Accepts ONLY a v2 signed bundle; verification uses the STORE-PINNED
        admin key. Admin private key JSON is never accepted (rejected earlier
        by the private-key field filter).
        """
        route_id = self._require_str(body, "route_id", max_len=256)
        bundle_raw = body.get("bundle")
        if not isinstance(bundle_raw, dict):
            raise _BadRequestError(
                "Field 'bundle' must be a pqenv-signed-policy-v2 bundle object"
            )
        # SignedPolicyBundle.from_dict rejects v1 (FORMAT_V1_REJECTED) and
        # malformed bundles with typed errors — no silent migration.
        bundle = SignedPolicyBundle.from_dict(bundle_raw)
        if bundle.format != SIGNED_POLICY_FORMAT_VERSION:
            raise _BadRequestError("Only pqenv-signed-policy-v2 bundles are accepted")
        # apply_signed_policy verifies against the STORE-PINNED admin
        # key. No caller-supplied trust anchor is passed.
        updated_policy = self._srv.store.apply_signed_policy(route_id, bundle)
        self._send_json(
            int(HTTPStatus.OK),
            {"updated_policy": updated_policy.to_dict()},
        )

    def _handle_killswitch(self, body: dict[str, Any]) -> None:
        """Admin-only emergency kill-switch.

        Two modes, BOTH fail-closed and neither accepts key material:
        - `bundle` mode: accepts ONLY a pqenv-signed-policy-v2 bundle and
          calls apply_signed_policy with store-pinned trust.
        - server-sign mode (`retire_suite` + `reason`): the server loads the
          live route, signs with the REGISTRY-HELD admin key (never a
          request-body key), and applies via store-pinned trust.
        allow_archive_read defaults to False; enabling it requires an explicit
        reason and is audited.
        """
        route_id = self._require_str(body, "route_id", max_len=256)

        bundle_raw = body.get("bundle")
        if bundle_raw is not None:
            # External-bundle mode: accept ONLY a v2 signed bundle.
            if not isinstance(bundle_raw, dict):
                raise _BadRequestError(
                    "Field 'bundle' must be a pqenv-signed-policy-v2 bundle object"
                )
            bundle = SignedPolicyBundle.from_dict(bundle_raw)
            if bundle.format != SIGNED_POLICY_FORMAT_VERSION:
                raise _BadRequestError("Only pqenv-signed-policy-v2 bundles are accepted")
            updated_policy = self._srv.store.apply_signed_policy(route_id, bundle)
            self._send_json(
                int(HTTPStatus.OK),
                {"mode": "external_bundle", "updated_policy": updated_policy.to_dict()},
            )
            return

        # Server-sign mode: sign with the REGISTRY-HELD admin key.
        current = self._load_route_or_400(route_id)
        if not current.admin_key_id:
            raise AdmissionError(
                f"Route {route_id!r} has no pinned admin key (legacy row); reprovision required"
            )
        retire_suite_raw = body.get("retire_suite")
        if retire_suite_raw is None:
            raise _BadRequestError(
                "Provide either 'bundle' (v2 signed policy) or 'retire_suite' + 'reason'"
            )
        retire_suite = _parse_suite_field(retire_suite_raw, "retire_suite")
        reason = self._optional_str(body, "reason", "Emergency suite kill-switch", max_len=512)
        allow_archive_read = body.get("allow_archive_read", False)
        if allow_archive_read is True:
            # Archive read of a killed suite is an explicit audited opt-in.
            archive_reason = self._optional_str(body, "archive_reason", "", max_len=512)
            if not archive_reason:
                raise _BadRequestError(
                    "allow_archive_read=true requires an explicit 'archive_reason'"
                )
            self._audit_admin_event(
                "KILLSWITCH_ARCHIVE_OPT_IN",
                "ACCEPTED",
                f"route={route_id} reason={archive_reason[:128]}",
            )
            archive_flag = True
        elif allow_archive_read in (False, None):
            archive_flag = False
        else:
            raise _BadRequestError("Field 'allow_archive_read' must be a boolean")

        registry = self._srv.key_registry
        # The admin SIGNING key comes from the server-held registry,
        # matched to the route's store-pinned admin_key_id. NEVER from the
        # request body. Fails closed if unavailable.
        admin_key = registry.get_signing_keypair(current.admin_key_id)
        if admin_key.key_id_hex != current.admin_key_id:
            raise KeyValidationError("Registry admin key does not match the store-pinned admin key")

        # emergency_kill_switch is called with the SERVER-HELD key,
        # never a request-body key. allow_archive_read defaults to False.
        bundle = emergency_kill_switch(
            current.policy,
            retire_suite.suite_id,
            admin_key,
            route_id=route_id,
            reason=reason,
            allow_archive_read=archive_flag,
        )
        # Store-pinned trust: apply_signed_policy verifies against the key
        # pinned at provisioning — not any caller-supplied anchor.
        updated_policy = self._srv.store.apply_signed_policy(route_id, bundle)
        self._send_json(
            int(HTTPStatus.OK),
            {
                "mode": "server_signed",
                "bundle": bundle.to_dict(),
                "updated_policy": updated_policy.to_dict(),
            },
        )

    def _handle_tls_probe(self, body: dict[str, Any]) -> None:
        """TLS probe behind an exact allowlist + explicit private opt-in.

        - tls_allowlist defaults EMPTY => endpoint disabled (403).
        - Only an exact lowercase "host:port" allowlist match may proceed.
        - probe_tls_endpoint(..., allow_private=True) is called ONLY when the
          allowlist matches AND allow_private_tls=True was explicitly set.
        - SNI (server_hostname) must equal the requested host.
        - Bounded concurrency (semaphore) and timeout caps.
        """
        srv = self._srv
        if not srv.tls_allowlist:
            raise _ForbiddenError(
                "TLS probe endpoint is disabled (no tls_allowlist configured)"
            )

        host = body.get("host")
        if not isinstance(host, str) or not host.strip():
            raise _BadRequestError("Field 'host' must be a non-empty string")
        host_norm = host.strip().lower()
        # Reject host strings containing schemes/paths/whitespace.
        if any(c in host_norm for c in ("/", "\\", " ", "\t", "://")):
            raise _BadRequestError("Field 'host' must be a bare hostname or IP literal")

        port_raw = body.get("port", 443)
        if isinstance(port_raw, bool) or not isinstance(port_raw, int) or not (1 <= port_raw <= 65535):
            raise _BadRequestError("Field 'port' must be an integer in 1..65535")

        timeout_raw = body.get("timeout", 5.0)
        if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, (int, float)):
            raise _BadRequestError("Field 'timeout' must be numeric")
        timeout = float(timeout_raw)
        # Cap the client-controlled timeout.
        if not (0.2 <= timeout <= TLS_PROBE_TIMEOUT_CAP_SECONDS):
            raise _BadRequestError(
                f"Field 'timeout' must be in 0.2..{TLS_PROBE_TIMEOUT_CAP_SECONDS} seconds"
            )

        profile = validate_profile(self._optional_str(body, "profile", "nsa-pp-26-4956", max_len=64))

        # SNI must equal the requested host.
        sni_raw = body.get("server_hostname")
        if sni_raw is not None:
            if not isinstance(sni_raw, str) or not sni_raw.strip():
                raise _BadRequestError("Field 'server_hostname' must be a non-empty string")
            if sni_raw.strip().lower() != host_norm:
                raise _BadRequestError("SNI (server_hostname) must equal the requested host")
        sni = host_norm  # SNI always equals the requested host

        # EXACT lowercase host:port allowlist match required.
        target_key = f"{host_norm}:{port_raw}"
        if target_key not in srv.tls_allowlist:
            raise _ForbiddenError(
                f"TLS probe target {target_key!r} is not in the configured allowlist"
            )

        # Bounded probe concurrency.
        if not srv._tls_probe_semaphore.acquire(blocking=False):
            # Capacity, not an authentication failure -> 503.
            raise _ServiceBusyError("Too many concurrent TLS probes; try again later")
        try:
            # allow_private=True is passed ONLY when the allowlist
            # matches AND allow_private_tls was explicitly enabled.
            tls_res = probe_tls_endpoint(
                host_norm,
                port_raw,
                timeout=timeout,
                profile=profile,
                server_hostname=sni,
                allow_private=srv.allow_private_tls,
            )
        finally:
            srv._tls_probe_semaphore.release()
        self._send_json(int(HTTPStatus.OK), tls_res.to_dict())


# ---------------------------------------------------------------------------
# create_server with fail-closed defaults
# ---------------------------------------------------------------------------


def _normalize_tls_allowlist(entries: Any) -> frozenset[str]:
    """Normalize tls_allowlist to exact lowercase 'host:port' entries.

    Each entry must be exactly "host:port" (lowercase). Invalid entries raise
    ValueError at startup — fail closed, never silently ignore.
    """
    if entries is None:
        return frozenset()
    if isinstance(entries, str):
        entries = [entries]
    out: set[str] = set()
    for entry in entries:
        if not isinstance(entry, str):
            raise ValueError(f"tls_allowlist entries must be strings, got {type(entry).__name__}")
        norm = entry.strip().lower()
        if not norm:
            continue
        host, sep, port_str = norm.rpartition(":")
        if not sep or not host or not port_str.isdigit():
            raise ValueError(
                f"tls_allowlist entry {entry!r} must be exactly 'host:port' (lowercase)"
            )
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(f"tls_allowlist entry {entry!r} has invalid port")
        out.add(f"{host}:{port}")
    return frozenset(out)


def create_server(
    host: str = "127.0.0.1",
    port: int = 8443,
    *,
    data_dir: str | Path,
    token: str | None = None,
    scan_root: str | Path | None = None,
    admin_token: str | None = None,
    tls_allowlist: tuple[str, ...] | list[str] | str | None = None,
    allow_private_tls: bool = False,
    handler_read_deadline_seconds: float = HANDLER_READ_TIMEOUT_SECONDS,
    max_concurrent_handlers: int = MAX_CONCURRENT_HANDLERS,
    header_read_deadline_seconds: float | None = None,
    strict_auth_lockout: bool = False,
) -> PQSentinelServer:
    """Create a configured `PQSentinelServer` backed by `<data_dir>/pqsentinel.db`.

    Fail-closed defaults:
    - `scan_root` is REQUIRED: None raises ValueError (no unconfined
      arbitrary-path scanning).
    - `admin_token` is optional: when unset, all admin routes are DISABLED
      (503), never implicitly authorized by the normal bearer token.
    - `tls_allowlist` defaults to EMPTY: the TLS probe endpoint is disabled
      (403) until exact lowercase host:port entries are configured.
    - `allow_private_tls` defaults to False: probe_tls_endpoint(...,
      allow_private=True) is never called without both an exact allowlist
      match AND this explicit opt-in.
    - `handler_read_deadline_seconds`: the TOTAL per-request
      monotonic read deadline; every recv is bounded by the time remaining
      until it, so trickled bytes cannot extend it.
    - `max_concurrent_handlers`: bound on concurrent handler threads.
    - `token` / `admin_token` must pass the strength floor and must
      differ; violations raise ValueError BEFORE anything is created on disk
      (the error never contains the token value). `token=None` generates
      `secrets.token_urlsafe(32)`.
    - `header_read_deadline_seconds`: deadline for the request line +
      headers; default min(HANDLER_HEADER_DEADLINE_SECONDS, TOTAL deadline).
    - `strict_auth_lockout` (opt-in): refuse even the correct bearer
      token while the per-IP aggregate lockout is active (no success oracle;
      default False keeps the correct token usable during a lockout).
    - A non-loopback `host` is allowed but logged as a WARNING (plaintext HTTP
      carries both tokens).
    """
    if scan_root is None:
        raise ValueError(
            "scan_root is REQUIRED (fail-closed default). "
            "Pass an explicit directory to confine posture scans."
        )

    if token is None:
        resolved_token = secrets.token_urlsafe(32)
    else:
        resolved_token = _validate_token_strength(token, "Server token")

    resolved_admin_token: str | None = None
    if admin_token is not None:
        resolved_admin_token = _validate_token_strength(admin_token, "admin_token")
        if hmac.compare_digest(
            resolved_admin_token.encode("utf-8"), resolved_token.encode("utf-8")
        ):
            raise ValueError(
                "admin_token must differ from the bearer token (otherwise every bearer "
                "holder is an admin)"
            )

    # Reject UNC/device scan_root before resolve() (no SMB contact).
    scan_root_str = str(scan_root)
    if scan_root_str.startswith(("\\\\", "//")):
        raise ValueError("scan_root must not be a UNC or device path")
    scan_path_resolved = Path(scan_root).resolve()
    # Path-free, actionable messages (strerror is what the CLI prints).
    if not scan_path_resolved.exists():
        raise FileNotFoundError(
            errno.ENOENT, "Configured scan_root does not exist", str(scan_path_resolved)
        )
    if not scan_path_resolved.is_dir():
        raise ValueError("Configured scan_root is not a directory")

    allowlist = _normalize_tls_allowlist(tls_allowlist)

    if not is_loopback_host(host):
        logger.warning(
            "PQ-Sentinel is binding to NON-LOOPBACK address %r over plaintext HTTP: the "
            "bearer and admin tokens and all API payloads are exposed to the network.",
            host,
        )

    data_path = Path(data_dir).resolve()
    data_path.mkdir(parents=True, exist_ok=True)

    return PQSentinelServer(
        (host, port),
        data_dir=data_path,
        token=resolved_token,
        scan_root=scan_path_resolved,
        admin_token=resolved_admin_token,
        tls_allowlist=allowlist,
        allow_private_tls=bool(allow_private_tls),
        handler_read_deadline_seconds=handler_read_deadline_seconds,
        max_concurrent_handlers=max_concurrent_handlers,
        header_read_deadline_seconds=header_read_deadline_seconds,
        strict_auth_lockout=bool(strict_auth_lockout),
    )
