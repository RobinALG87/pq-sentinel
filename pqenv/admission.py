"""Stateful SQLite-backed admission store with TOCTOU-free policy enforcement.

Security properties:
- WAL mode + `PRAGMA synchronous=FULL` + `BEGIN IMMEDIATE` single-writer serialization.
- Verifies envelope outside the writer lock, then re-checks active route status, live DB
  policy/revocations, and unshifted credential/expiry timestamps inside `BEGIN IMMEDIATE`
  before any inbox lookup or insert (closing check-then-act TOCTOU races and the inbox
  existence oracle).
- Atomic admission + hash-chained `AuditLedger` commit in ONE `BEGIN IMMEDIATE` transaction.
- Bounded per-route `quarantine` quota (`max_quarantine_per_route`) preserves original inbox
  entries on conflict without starving valid deliveries.

Hardening:
- **Store-pinned admin authority:** `provision_route` requires an
  `admin_pub` trust anchor and stores its canonical public JSON + key id in the routes
  table. `apply_signed_policy` verifies every bundle against the STORE-PINNED key, never
  against caller-supplied trust. The legacy `admin_pub` argument survives only as a
  deprecated mismatch check. Initial epoch must be exactly 1 and `policy_id == route_id`
  (prevents unsigned epoch squatting). Admin rotation is unsupported in this release
  (reprovision-only).
- **Route-bound v2 bundles:** bundles are verified with signed
  `route_id`, strict `current_epoch`, `policy_id` continuity and `issued_at` freshness.
- **Authenticated dedup identity:** PQEV1 admission dedup,
  conflict, quarantine and audit identity use EXCLUSIVELY the full 64-hex `header_hash`
  of the ciphertext. Caller `msg_id_hex` is deprecated, format-validated but IGNORED
  metadata — it never influences dedup, conflict, quarantine, audit identity or results.
  PQEV1 is ciphertext-scoped: re-sealing the same plaintext yields a fresh `header_hash`
  (new KEM randomness) and is admitted as a NEW message; only byte-identical replay is
  DUPLICATE. PQEV2 admission remains fail-closed/unimplemented in this release.
- **Audit-on-reject:** every policy-update rejection persists exactly
  one REJECTED audit event, committed in its OWN transaction before the typed error is
  raised — append-then-raise rollback loss is structurally impossible here.
- Canonical route-id rule everywhere: 1–128 chars, no controls, no truncation.
- SQLite lock/busy errors surface as typed retryable `StoreBusyError` (via
  `immediate_transaction`); rollback recovery is explicit.

Integrity hardening:
- **Chain-verifiable provisioned-admin-pin binding:** `provision_route` stores
  the epoch-1 policy hash in the `provision_policy_hash` routes column and writes the
  PROVISION_ROUTE audit event's `detail_hash` as a domain-separated binding digest over
  (route_id, admin_key_id, admin_pub_json, provision_policy_hash). The binding digest and
  the shared check rule live in audit.py (`compute_admin_pin_binding` /
  `check_admin_pin_binding`) so BOTH this governance path (`_verify_admin_pin_binding`) and
  `AuditLedger.verify_chain` enforce the identical rule — a simple routes-table pin swap
  fails closed at governance use AND makes `verify_chain` report invalid (typed
  `AuditIntegrityError` with `raise_on_error=True`), closing the monitoring/false-assurance
  gap. No admission<->audit import cycle: admission imports audit; audit never imports
  admission. DOCUMENTED RESIDUAL: a full consistent DB rewrite (routes row AND hash chain
  AND head checkpoint rewritten together) remains undetectable without an external
  signed/witnessed anchor — that remains a production deployment requirement, not solved
  here.
- **Typed routes-loader integrity errors:** `_row_to_route` strictly checks
  SQLite storage classes (no `int()`/`str()` coercion of tampered columns) and wraps all
  stored-JSON/policy parsing failures in typed `AuditIntegrityError` (DB tampering
  suspected) — never a raw `ValueError`/`KeyError`. `apply_signed_policy` persists one
  REJECTED audit event (codes `ROUTE_RECORD_INTEGRITY` / `ADMIN_PIN_INTEGRITY` /
  `AUDIT_CHAIN_INTEGRITY`) before raising when route context exists.
- **Rejection audit survives quota saturation:** `_reject_policy_update` appends
  through the audit ledger's reserved security channel (`security_reserved=True`), so
  governance rejections remain chain-linked REJECTED event rows with their reason code.
- **Library trust boundary (documented, not fixed):** `now_utc` and
  `max_clock_skew` on `apply_signed_policy`/`admit_bytes` are CALLER-CONTROLLED. Direct
  library callers can weaken freshness/expiry enforcement by passing artificial values;
  the store defaults to real time but accepts caller overrides by design. Production
  integrations MUST NOT expose these parameters to untrusted callers.
- **Unauthenticated traffic does not consume the hash-chain quota:** the live
  policy is checked explicitly (`check_open`) BEFORE `open_envelope`, and every policy
  violation detected before signature verification is an O(1) `invalid_rejection_counters`
  increment (bucket `POLICY_VIOLATION`, `audit_seq=None`), not a chained ADMIT/INVALID row.
  Frames on a suspended route are counted in bucket `ROUTE_SUSPENDED` before parsing
  (`audit_seq=None`). Governance events (PROVISION_ROUTE, APPLY_POLICY/ACCEPTED,
  SUSPEND_ROUTE, RESUME_ROUTE) use the ledger's governance channel and are always chained.
  Residual: authenticated replays (DUPLICATE) and post-verification INVALID outcomes are
  still chained ADMIT rows under the normal quota, so a captured valid envelope can still
  saturate the per-route ADMIT quota (governance stays chained).
- **Route-state anchor:** governance events carry `compute_route_state_digest` of the
  resulting route state in `msg_id_hex`; admission (snapshot and commit), policy updates and
  resume verify the live row against the latest anchor and fail closed with typed
  `AuditIntegrityError`. Suspend is never blocked (safety action) but does not re-anchor a
  tampered state. `get_route` stays a lenient inspection read.
- **Bounded epoch step:** epoch jumps larger than `MAX_EPOCH_STEP` are rejected
  (`EPOCH_JUMP_TOO_LARGE`, one REJECTED event) so a single signed bundle cannot push a
  route to the epoch ceiling and freeze its governance. Contiguity (`epoch == live + 1`)
  is deliberately NOT imposed.
- Sender/recipient ids use the strict ASCII 64-hex rule.
- **Strict integers:** `now_utc`/`issued_at`/`expires_at` must be `int` (not bool/float); `now_utc`
  must lie in 0..2**63-1 (`AdmissionError`); out-of-range admission timestamps are an
  `INVALID_TIMESTAMP` outcome instead of a raw `OverflowError`. Inbox/quarantine readers
  check SQLite storage classes (typed `AuditIntegrityError`, no coercion).
- `provision_route` refuses a route id that already has a PROVISION_ROUTE event.
- The admin key must differ from the route's sender key (role separation).
- ADMIT payload outcomes roll up under a fixed reason code, never the payload digest.
- Known limitation (deliberate): ACCEPTED/DUPLICATE/CONFLICT audit events still
  carry the unkeyed `payload_sha3` as `detail_hash`.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import NoReturn

from .audit import (
    ADMIN_PIN_BINDING_DOMAIN,
    PROVISION_ROUTE_ACTION,
    AuditLedger,
    check_admin_pin_binding,
    check_route_state_anchor,
    compute_admin_pin_binding,
    compute_route_state_digest,
    configure_sqlite_connection,
    hash_detail,
    immediate_transaction,
)
from .envelope import inspect_envelope, open_envelope
from .errors import (
    AdmissionError,
    AuditIntegrityError,
    AuthenticationError,
    DecryptionError,
    EnvelopeFormatError,
    KeyValidationError,
    PolicyViolationError,
)
from .keys import EncryptionKeyPair, SigningPublicKey
from .policy import PeerPolicy, is_utf8_encodable, normalize_hex64, validate_route_id
from .signed_policy import (
    SignedPolicyBundle,
    SignedPolicyError,
    verify_policy_bundle,
)

ROUTE_STATUS_ACTIVE = "ACTIVE"
ROUTE_STATUS_SUSPENDED = "SUSPENDED"

MAX_CALLER_MSG_ID_LEN = 128
"""Bound for the deprecated, ignored caller `msg_id_hex` metadata."""

MAX_EPOCH_STEP = 2**32
"""Largest accepted epoch increase in one signed policy update.

An engineering safety bound so that one signed bundle cannot jump a route to the epoch
ceiling (2**63-1) and freeze its governance forever. It does NOT impose contiguity
(`epoch == live + 1`); that is deliberately left open."""

MAX_STORE_INT = 2**63 - 1
"""SQLite signed 64-bit INTEGER maximum; larger timestamps are rejected."""

_ADMIT_PAYLOAD_ROLLUP_DETAIL = hash_detail("ADMIT_PAYLOAD_DIGEST_ELIDED")
"""Fixed rollup reason for ACCEPTED/DUPLICATE/CONFLICT ADMIT events: rollups stay
bounded per route and never carry payload digests."""


def _require_int(value: object, field: str) -> int:
    """Strict integer argument: `bool`/`float`/`str` are rejected, never coerced."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise AdmissionError(f"{field} must be an integer, got {type(value).__name__}")
    return value


def _require_now(value: int | None) -> int:
    """Strict `now_utc`: int in 0..MAX_STORE_INT, default real time."""
    if value is None:
        return int(time.time())
    now = _require_int(value, "now_utc")
    if not (0 <= now <= MAX_STORE_INT):
        raise AdmissionError(f"now_utc must be within 0..{MAX_STORE_INT}, got {now}")
    return now

# The admin-pin binding digest + shared check rule live in audit.py (the audit-chain
# domain) so AuditLedger.verify_chain and this governance path enforce one identical rule
# without an admission<->audit import cycle. Re-exported here for backward compatibility.


class AdmissionOutcome(StrEnum):
    """Terminal or gating outcome for one `admit_bytes` evaluation."""

    ACCEPTED = "ACCEPTED"
    DUPLICATE = "DUPLICATE"
    CONFLICT = "CONFLICT"
    INVALID = "INVALID"
    SUSPENDED = "SUSPENDED"


@dataclass(frozen=True, slots=True)
class AdmissionResult:
    """Result of stateful envelope admission.

    `msg_id_hex` is the AUTHENTICATED dedup identity: the full 64-hex `header_hash` of the
    admitted ciphertext (empty when no authenticated identity exists, e.g. unparseable
    frames or early route-suspension rejections). Caller-supplied message ids never
    appear here.
    """

    outcome: AdmissionOutcome
    seq: int | None
    msg_id_hex: str
    audit_seq: int | None
    epoch: int | None = None
    suite_id: int | None = None
    payload_sha3: str | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class InboxRecord:
    """Committed payload record stored in the route inbox.

    `msg_id_hex` is the full 64-hex `header_hash` dedup key, not a caller value.
    """

    seq: int
    route_id: str
    msg_id_hex: str
    sender_id: str
    suite_id: int
    issued_at: int
    expires_at: int
    payload_sha3: str
    payload: bytes
    admitted_at: int


@dataclass(frozen=True, slots=True)
class QuarantineRecord:
    """Bounded conflict-hash record stored when an already-accepted ID recurs with new content."""

    seq: int
    route_id: str
    msg_id_hex: str
    original_sha3: str
    conflicting_sha3: str
    recorded_at: int


@dataclass(frozen=True, slots=True)
class RouteRecord:
    """Provisioned route configuration and active monotonic policy snapshot.

    `admin_key_id` / `admin_pub_json` hold the STORE-PINNED admin trust anchor.
    They are `None` only on pre-hardening legacy rows; such routes fail closed in
    `apply_signed_policy` (`NO_PINNED_ADMIN`) until reprovisioned.

    `provision_policy_hash` holds the epoch-1 policy hash captured at provisioning; it is
    a component of the chain-verifiable admin-pin binding digest. It is `None`
    on rows provisioned before the binding was introduced; such rows fail closed in
    `apply_signed_policy` (`ADMIN_PIN_INTEGRITY`) until reprovisioned.
    """

    route_id: str
    sender_id: str
    recipient_id: str
    expected_context: str
    status: str
    active_epoch: int
    policy: PeerPolicy
    updated_at: int
    admin_key_id: str | None = None
    admin_pub_json: str | None = None
    provision_policy_hash: str | None = None


def _validate_hex64(value: str, field_name: str) -> str:
    """Strict 64-hex: strip/lower, then an ASCII `[0-9a-f]{64}` full match."""
    norm = normalize_hex64(value)
    if norm is None:
        raise AdmissionError(f"{field_name} must be a 64-char hex SHA3-256 digest")
    return norm


def _clamp_store_int(value: int) -> int:
    """Clamp a paging argument into the SQLite INTEGER range (no raw OverflowError)."""
    return max(-MAX_STORE_INT, min(MAX_STORE_INT, int(value)))


def _strict_col_int(value: object, table: str, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AuditIntegrityError(
            f"{table}.{field} has non-INTEGER storage class ({type(value).__name__}); DB tampering suspected"
        )
    return value


def _strict_col_text(value: object, table: str, field: str) -> str:
    if not isinstance(value, str):
        raise AuditIntegrityError(
            f"{table}.{field} has non-TEXT storage class ({type(value).__name__}); DB tampering suspected"
        )
    return value


def _strict_col_blob(value: object, table: str, field: str) -> bytes:
    if not isinstance(value, bytes):
        raise AuditIntegrityError(
            f"{table}.{field} has non-BLOB storage class ({type(value).__name__}); DB tampering suspected"
        )
    return value


def _validate_caller_msg_id(msg_id_hex: str | None) -> None:
    """Validate the DEPRECATED caller `msg_id_hex` metadata.

    The value is validated (non-empty, <=128 chars, no control characters) so malformed
    input fails loudly, but it is never returned or used: dedup, conflict, quarantine and
    audit identity derive exclusively from the authenticated `header_hash`.
    """
    if msg_id_hex is None:
        return
    norm = msg_id_hex.strip()
    if not norm:
        raise AdmissionError("msg_id_hex must not be empty when provided")
    if len(norm) > MAX_CALLER_MSG_ID_LEN:
        raise AdmissionError(
            f"msg_id_hex exceeds maximum length {MAX_CALLER_MSG_ID_LEN} (got {len(norm)}); "
            "caller message ids are deprecated ignored metadata"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in norm):
        raise AdmissionError("msg_id_hex must not contain control characters")


def _validate_timestamps(
    *,
    issued_at: int | None,
    expires_at: int | None,
    now_utc: int,
    max_clock_skew: int,
) -> str | None:
    """Validate order timestamps without shifting the expiry clock by skew.

    NOTE (known limitation): for PQEV1 these timestamps are caller-asserted
    application metadata — the v1 wire format carries no signed timestamps. Expiry
    enforcement here is therefore NOT cryptographically bound; applications requiring
    authenticated expiry must use a format that signs it (PQEV2 admission remains
    unimplemented/fail-closed in this release).
    """
    if issued_at is not None:
        if issued_at < 0 or issued_at > MAX_STORE_INT:
            return "INVALID_TIMESTAMP"
        if issued_at > now_utc + max_clock_skew:
            return "FUTURE_ISSUED_AT"
    if expires_at is not None and expires_at != 0:
        if expires_at < 0 or expires_at > MAX_STORE_INT:
            return "INVALID_TIMESTAMP"
        if issued_at is not None and issued_at >= expires_at:
            return "INVALID_LIFETIME"
        if now_utc >= expires_at:
            return "EXPIRED"
    return None


class AdmissionStore:
    """SQLite-backed stateful inbox, policy CAS, quarantine, and atomic audit store."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        max_events_per_route: int = 10000,
        max_quarantine_per_route: int = 1000,
    ) -> None:
        if max_quarantine_per_route < 0:
            raise ValueError(
                f"max_quarantine_per_route must be >= 0, got {max_quarantine_per_route}"
            )
        self._db_path = str(db_path)
        self._max_events_per_route = int(max_events_per_route)
        self._max_quarantine_per_route = int(max_quarantine_per_route)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._db_path,
            timeout=30.0,
            isolation_level=None,
            check_same_thread=False,
        )
        configure_sqlite_connection(self._conn)
        with self._lock, immediate_transaction(self._conn):
            self._init_schema(self._conn)
        self._audit = AuditLedger(
            self._db_path,
            max_events_per_route=self._max_events_per_route,
            _shared_conn=self._conn,
            _shared_lock=self._lock,
        )

    @property
    def audit(self) -> AuditLedger:
        """Return the `AuditLedger` sharing this store's database."""
        return self._audit

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> AdmissionStore:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    @staticmethod
    def _init_schema(conn: sqlite3.Connection) -> None:
        AuditLedger.init_schema(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS routes (
                route_id TEXT PRIMARY KEY,
                sender_id TEXT NOT NULL,
                recipient_id TEXT NOT NULL,
                expected_context TEXT NOT NULL,
                status TEXT NOT NULL,
                active_epoch INTEGER NOT NULL,
                policy_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                admin_key_id TEXT,
                admin_pub_json TEXT,
                provision_policy_hash TEXT
            )
            """
        )
        # Migration for pre-hardening DBs: add the pinned-admin columns if missing.
        # Legacy rows get NULL admin columns and fail closed in apply_signed_policy.
        existing_cols = {
            str(r["name"]) for r in conn.execute("PRAGMA table_info(routes)").fetchall()
        }
        if "admin_key_id" not in existing_cols:
            conn.execute("ALTER TABLE routes ADD COLUMN admin_key_id TEXT")
        if "admin_pub_json" not in existing_cols:
            conn.execute("ALTER TABLE routes ADD COLUMN admin_pub_json TEXT")
        if "provision_policy_hash" not in existing_cols:
            # Rows provisioned before the binding was introduced get NULL here and
            # fail closed on the governance path (ADMIN_PIN_INTEGRITY) until reprovisioned.
            conn.execute("ALTER TABLE routes ADD COLUMN provision_policy_hash TEXT")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS inbox (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                route_id TEXT NOT NULL,
                msg_id_hex TEXT NOT NULL,
                sender_id TEXT NOT NULL,
                suite_id INTEGER NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                payload_sha3 TEXT NOT NULL,
                payload BLOB NOT NULL,
                admitted_at INTEGER NOT NULL,
                UNIQUE(route_id, msg_id_hex)
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_inbox_route_seq ON inbox(route_id, seq)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS quarantine (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                route_id TEXT NOT NULL,
                msg_id_hex TEXT NOT NULL,
                original_sha3 TEXT NOT NULL,
                conflicting_sha3 TEXT NOT NULL,
                recorded_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_quarantine_route_seq ON quarantine(route_id, seq)"
        )

    @staticmethod
    def _strict_route_text(value: object, field: str, route_id: object) -> str:
        """Strict TEXT-column read: no str() coercion of tampered storage classes."""
        if not isinstance(value, str):
            raise AuditIntegrityError(
                f"Route {route_id!r} column {field!r} has non-TEXT storage class "
                f"(got {type(value).__name__}); DB tampering suspected"
            )
        return value

    @staticmethod
    def _strict_route_int(value: object, field: str, route_id: object) -> int:
        """Strict INTEGER-column read: REAL/TEXT confusion fails closed, no int() truncation."""
        if isinstance(value, bool) or not isinstance(value, int):
            raise AuditIntegrityError(
                f"Route {route_id!r} column {field!r} has non-INTEGER storage class "
                f"(got {type(value).__name__}); DB tampering suspected"
            )
        return value

    @staticmethod
    def _row_to_route(row: sqlite3.Row) -> RouteRecord:
        """Strict row -> RouteRecord conversion.

        Any storage-class confusion or unparseable stored JSON maps to a typed
        `AuditIntegrityError` (DB tampering suspected) — never a raw ValueError/KeyError
        and never a silent coercion/truncation of a tampered value.
        """
        keys = set(row.keys())
        route_id_raw = row["route_id"]
        route_id = (
            route_id_raw
            if isinstance(route_id_raw, str)
            else repr(route_id_raw)
        )
        policy_json_raw = row["policy_json"]
        if not isinstance(policy_json_raw, str):
            raise AuditIntegrityError(
                f"Route {route_id!r} column 'policy_json' has non-TEXT storage class "
                f"(got {type(policy_json_raw).__name__}); DB tampering suspected"
            )
        try:
            policy = PeerPolicy.from_dict(json.loads(policy_json_raw))
        except AuditIntegrityError:
            raise
        except Exception as exc:
            raise AuditIntegrityError(
                f"Stored policy_json for route {route_id!r} is unreadable or non-canonical "
                f"(DB tampering suspected): {exc!r}"
            ) from exc

        def _nullable_text(column: str) -> str | None:
            if column not in keys:
                return None
            raw = row[column]
            if raw is None:
                return None
            return AdmissionStore._strict_route_text(raw, column, route_id)

        return RouteRecord(
            route_id=AdmissionStore._strict_route_text(route_id_raw, "route_id", route_id),
            sender_id=AdmissionStore._strict_route_text(row["sender_id"], "sender_id", route_id),
            recipient_id=AdmissionStore._strict_route_text(row["recipient_id"], "recipient_id", route_id),
            expected_context=AdmissionStore._strict_route_text(
                row["expected_context"], "expected_context", route_id
            ),
            status=AdmissionStore._strict_route_text(row["status"], "status", route_id),
            active_epoch=AdmissionStore._strict_route_int(row["active_epoch"], "active_epoch", route_id),
            policy=policy,
            updated_at=AdmissionStore._strict_route_int(row["updated_at"], "updated_at", route_id),
            admin_key_id=_nullable_text("admin_key_id"),
            admin_pub_json=_nullable_text("admin_pub_json"),
            provision_policy_hash=_nullable_text("provision_policy_hash"),
        )

    def _load_route(self, route_id: str, *, verify_anchor: bool = False) -> RouteRecord | None:
        """Load a route row strictly.

        With `verify_anchor=True` the live security state must match the route's
        latest chained governance anchor, else typed `AuditIntegrityError`.
        """
        row = self._conn.execute(
            """
            SELECT route_id, sender_id, recipient_id, expected_context,
                   status, active_epoch, policy_json, updated_at,
                   admin_key_id, admin_pub_json, provision_policy_hash
            FROM routes
            WHERE route_id = ?
            """,
            (route_id,),
        ).fetchone()
        if row is None:
            return None
        record = self._row_to_route(row)
        if verify_anchor:
            error = self._route_anchor_error(record)
            if error is not None:
                raise AuditIntegrityError(error)
        return record

    @staticmethod
    def _route_state_digest(
        record: RouteRecord,
        *,
        status: str | None = None,
        active_epoch: int | None = None,
        policy: PeerPolicy | None = None,
    ) -> str:
        """Route-state anchor digest of `record`, optionally with overridden new values."""
        return compute_route_state_digest(
            route_id=record.route_id,
            sender_id=record.sender_id,
            recipient_id=record.recipient_id,
            expected_context=record.expected_context,
            status=record.status if status is None else status,
            active_epoch=record.active_epoch if active_epoch is None else active_epoch,
            policy_hash_hex=(record.policy if policy is None else policy).policy_hash_hex(),
        )

    def _route_anchor_error(self, record: RouteRecord) -> str | None:
        """Compare the live record with its latest chained route-state anchor."""
        return check_route_state_anchor(
            route_id=record.route_id,
            sender_id=record.sender_id,
            recipient_id=record.recipient_id,
            expected_context=record.expected_context,
            status=record.status,
            active_epoch=record.active_epoch,
            policy_hash_hex=record.policy.policy_hash_hex(),
            anchored_digest=AuditLedger.latest_route_state_anchor(self._conn, record.route_id),
        )

    def _verify_admin_pin_binding(self, record: RouteRecord) -> None:
        """Verify the chain-verifiable provisioned-admin-pin binding.

        Delegates to the shared `check_admin_pin_binding` rule (audit.py) — the SAME rule
        `AuditLedger.verify_chain` enforces for every provisioned row, so a simple
        routes-table pin swap is detected both at governance use AND by chain
        verification/monitoring. Rows with NULL admin columns carry no usable pin and are
        skipped here (the NO_PINNED_ADMIN path fails them closed at governance).

        DOCUMENTED RESIDUAL: a full consistent DB rewrite (routes row AND hash chain AND
        head checkpoint rewritten together) remains undetectable without an external
        signed/witnessed anchor — a production deployment requirement, not solved here.
        """
        if record.admin_key_id is None or record.admin_pub_json is None:
            return  # legacy NULL-pin row: the NO_PINNED_ADMIN path handles it
        row = self._conn.execute(
            "SELECT detail_hash FROM audit_events WHERE route_id = ? AND action = ? "
            "ORDER BY seq ASC LIMIT 1",
            (record.route_id, PROVISION_ROUTE_ACTION),
        ).fetchone()
        error = check_admin_pin_binding(
            route_id=record.route_id,
            admin_key_id=record.admin_key_id,
            admin_pub_json=record.admin_pub_json,
            provision_policy_hash=record.provision_policy_hash,
            chained_detail_hash=row["detail_hash"] if row is not None else None,
        )
        if error is not None:
            raise AuditIntegrityError(error)

    def _pinned_admin_pub(self, record: RouteRecord) -> SigningPublicKey | None:
        """Load the store-pinned admin public key from a route record, verifying the
        chain-verifiable provision binding.

        Returns `None` for legacy rows without a pinned anchor (callers must fail closed).
        Raises `AuditIntegrityError` if the stored key material is unreadable, internally
        inconsistent, or breaks the chained provision binding — that indicates DB
        tampering, and verification must not proceed.
        """
        if record.admin_pub_json is None or record.admin_key_id is None:
            return None
        try:
            pub = SigningPublicKey.from_dict(json.loads(record.admin_pub_json))
        except Exception as exc:
            raise AuditIntegrityError(
                f"Pinned admin key material for route {record.route_id!r} is unreadable: {exc!r}"
            ) from exc
        if pub.key_id_hex != record.admin_key_id:
            raise AuditIntegrityError(
                f"Pinned admin key id mismatch on route {record.route_id!r} (DB tampering suspected)"
            )
        self._verify_admin_pin_binding(record)
        return pub

    def get_route(self, route_id: str) -> RouteRecord | None:
        """Fetch current route configuration and policy snapshot."""
        norm_route = validate_route_id(route_id)
        with self._lock:
            return self._load_route(norm_route)

    def provision_route(
        self,
        route_id: str,
        sender_id_hex: str,
        recipient_id_hex: str,
        expected_context: str,
        policy: PeerPolicy,
        *,
        admin_pub: SigningPublicKey,
        now_utc: int | None = None,
    ) -> None:
        """Provision a new active route with a STORE-PINNED admin trust anchor.

        - `admin_pub` is REQUIRED: its canonical public JSON and key id are stored in the
          routes table and become the only trust anchor for `apply_signed_policy`.
        - Initial `policy.epoch` must be exactly 1 (prevents unsigned far-future epoch
          squatting).
        - `policy.policy_id` must equal `route_id` (route-bound policy identity).
        - `route_id` follows the canonical rule: 1–128 chars, no controls, no truncation.
        - The epoch-1 policy hash is stored in `provision_policy_hash` and the
          PROVISION_ROUTE audit event's `detail_hash` is the chain-verifiable admin-pin
          binding digest over (route_id, admin_key_id, admin_pub_json,
          provision_policy_hash), so a later routes-table pin swap breaks the chain
          binding and is detected by `_verify_admin_pin_binding`.
        """
        norm_route = validate_route_id(route_id)
        if not isinstance(admin_pub, SigningPublicKey):
            raise KeyValidationError(
                f"admin_pub must be a SigningPublicKey, got {type(admin_pub).__name__}"
            )
        norm_sender = _validate_hex64(sender_id_hex, "sender_id_hex")
        norm_recipient = _validate_hex64(recipient_id_hex, "recipient_id_hex")
        if admin_pub.key_id_hex == norm_sender:
            # Role separation — a compromised sender key must not also be the
            # route's governance trust anchor.
            raise KeyValidationError(
                "admin_pub must differ from the route sender key (role separation)"
            )
        if not isinstance(policy, PeerPolicy):
            raise PolicyViolationError(f"policy must be a PeerPolicy, got {type(policy).__name__}")
        if not isinstance(expected_context, str) or not is_utf8_encodable(expected_context):
            raise PolicyViolationError("expected_context must be valid UTF-8 text")
        if policy.epoch != 1:
            raise PolicyViolationError(
                f"Initial policy epoch must be exactly 1, got {policy.epoch} "
                "(unsigned epoch squatting is rejected)"
            )
        if policy.policy_id != norm_route:
            raise PolicyViolationError(
                f"Initial policy_id {policy.policy_id!r} must equal route_id {norm_route!r}"
            )
        if policy.required_context is not None and policy.required_context != expected_context:
            raise PolicyViolationError(
                f"Policy required_context {policy.required_context!r} mismatches "
                f"route expected_context {expected_context!r}"
            )
        ts = _require_now(now_utc)
        policy_json = policy.to_json()
        policy_hash = policy.policy_hash_hex()
        # Chained route-state anchor for the freshly provisioned row.
        state_digest = compute_route_state_digest(
            route_id=norm_route,
            sender_id=norm_sender,
            recipient_id=norm_recipient,
            expected_context=expected_context,
            status=ROUTE_STATUS_ACTIVE,
            active_epoch=policy.epoch,
            policy_hash_hex=policy_hash,
        )
        admin_pub_json = json.dumps(
            admin_pub.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        # Chain-verifiable binding digest anchoring the pinned admin key (and the
        # initial policy hash) in the audit hash chain via the PROVISION_ROUTE event.
        pin_binding = compute_admin_pin_binding(
            norm_route, admin_pub.key_id_hex, admin_pub_json, policy_hash
        )

        with self._lock, immediate_transaction(self._conn):
            existing = self._conn.execute(
                "SELECT 1 FROM routes WHERE route_id = ?",
                (norm_route,),
            ).fetchone()
            if existing is not None:
                raise AdmissionError(f"Route {norm_route!r} is already provisioned")
            squat = self._conn.execute(
                "SELECT 1 FROM audit_events WHERE route_id = ? AND action = ? LIMIT 1",
                (norm_route, PROVISION_ROUTE_ACTION),
            ).fetchone()
            if squat is not None:
                # A PROVISION_ROUTE event already exists for an unprovisioned id —
                # the first chained binding would never match this route (squat/tampering).
                raise AuditIntegrityError(
                    f"Route {norm_route!r} already has a chained PROVISION_ROUTE event but no "
                    "routes row (binding squat or DB tampering suspected); refusing to provision"
                )
            self._conn.execute(
                """
                INSERT INTO routes (
                    route_id, sender_id, recipient_id, expected_context,
                    status, active_epoch, policy_json, updated_at,
                    admin_key_id, admin_pub_json, provision_policy_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    norm_route,
                    norm_sender,
                    norm_recipient,
                    expected_context,
                    ROUTE_STATUS_ACTIVE,
                    policy.epoch,
                    policy_json,
                    ts,
                    admin_pub.key_id_hex,
                    admin_pub_json,
                    policy_hash,
                ),
            )
            AuditLedger.append_event_in_tx(
                self._conn,
                route_id=norm_route,
                action=PROVISION_ROUTE_ACTION,
                outcome="ACCEPTED",
                epoch=policy.epoch,
                msg_id_hex=state_digest,
                suite_id=0,
                detail_hash=pin_binding,
                ts_utc=ts,
                max_events_per_route=self._max_events_per_route,
                governance=True,
            )

    def _reject_policy_update(
        self,
        norm_route: str,
        code: str,
        exc: Exception,
        *,
        epoch: int,
        suite_id: int,
        ts: int,
    ) -> NoReturn:
        """Persist EXACTLY ONE REJECTED audit event in its OWN transaction, then raise `exc`.

        Why: the pre-hardening code appended the REJECTED event inside the
        same `BEGIN IMMEDIATE` transaction and then raised, so the rollback discarded the
        event. Here the rejection event is committed separately BEFORE the typed error is
        raised, making append-then-raise rollback loss structurally impossible. If the
        audit append itself fails, the original typed rejection is still raised (chained
        from the audit failure) — the policy update is never applied either way.

        The append goes through the audit ledger's RESERVED SECURITY CHANNEL
        (`security_reserved=True`), so a governance rejection remains a chain-linked
        REJECTED event row carrying its reason code even when the route's normal audit
        quota is saturated (up to the bounded reserved-channel cap; beyond that the
        rollup key still preserves the reason code).
        """
        try:
            with self._lock, immediate_transaction(self._conn):
                AuditLedger.append_event_in_tx(
                    self._conn,
                    route_id=norm_route,
                    action="APPLY_POLICY",
                    outcome="REJECTED",
                    epoch=epoch,
                    suite_id=suite_id,
                    detail_hash=hash_detail(code),
                    ts_utc=ts,
                    max_events_per_route=self._max_events_per_route,
                    security_reserved=True,
                )
        except Exception as audit_exc:
            raise exc from audit_exc
        raise exc

    def apply_signed_policy(
        self,
        route_id: str,
        bundle: SignedPolicyBundle,
        admin_pub: SigningPublicKey | None = None,
        *,
        now_utc: int | None = None,
        max_clock_skew: int = 300,
    ) -> PeerPolicy:
        """Verify a signed v2 policy bundle against the STORE-PINNED admin key and CAS-apply it.

        Verification always uses the admin key pinned at provisioning — never
        caller-supplied trust. The legacy `admin_pub` argument is DEPRECATED and used only
        as a mismatch check against the pinned key; it is never a trust anchor.

        Every rejection path persists exactly one REJECTED audit event before raising:
        bad bundle type, legacy admin mismatch, missing pinned anchor, signature/route/
        epoch/freshness verification failures, revoked admin key, epoch rollback, policy_id
        change, tombstone removal, suite resurrection, context mismatch and CAS conflicts.
        Unknown routes raise `AdmissionError` without an audit event (no route context to
        attribute the event to; deliberate, documented).

        Store-integrity failures fail closed with typed `AuditIntegrityError`
        AND one REJECTED audit event where route context exists, with stable reason codes:
        `ROUTE_RECORD_INTEGRITY` (routes row unreadable/non-canonical on load),
        `ADMIN_PIN_INTEGRITY` (pinned admin key unreadable, internally inconsistent, or
        breaking the chain-verifiable provision binding — e.g. a routes-table pin swap),
        `AUDIT_CHAIN_INTEGRITY` (audit checkpoint/chain failure during the commit append).

        Library trust boundary (documented, not fixed): `now_utc` and
        `max_clock_skew` are CALLER-CONTROLLED. The store defaults `now_utc` to real time,
        but a direct library caller can pass artificial values (e.g. `now_utc=0`) to defeat
        bundle freshness. Production integrations MUST NOT expose these parameters to
        untrusted callers.
        """
        norm_route = validate_route_id(route_id)
        if _require_int(max_clock_skew, "max_clock_skew") < 0:
            raise AdmissionError(f"max_clock_skew must be >= 0, got {max_clock_skew}")
        ts = _require_now(now_utc)
        bundle_suite_id = bundle.suite_id if isinstance(bundle, SignedPolicyBundle) else 0

        current: RouteRecord | None = None
        with self._lock:
            try:
                current = self._load_route(norm_route)
            except AuditIntegrityError as exc:
                # Tampered routes row — typed error + one REJECTED event (route
                # context exists; the audit append does not depend on the routes table).
                self._reject_policy_update(
                    norm_route,
                    "ROUTE_RECORD_INTEGRITY",
                    exc,
                    epoch=0,
                    suite_id=bundle_suite_id,
                    ts=ts,
                )
        if current is None:
            raise AdmissionError(f"Unknown route {norm_route!r}")

        if not isinstance(bundle, SignedPolicyBundle):
            self._reject_policy_update(
                norm_route,
                "BAD_BUNDLE_TYPE",
                AdmissionError(
                    f"bundle must be a SignedPolicyBundle, got {type(bundle).__name__}"
                ),
                epoch=current.active_epoch,
                suite_id=0,
                ts=ts,
            )

        pinned_pub: SigningPublicKey | None = None
        try:
            pinned_pub = self._pinned_admin_pub(current)
        except AuditIntegrityError as exc:
            # Pin material unreadable/inconsistent or binding mismatch (pin
            # swap) — typed error + one REJECTED event before raising.
            self._reject_policy_update(
                norm_route,
                "ADMIN_PIN_INTEGRITY",
                exc,
                epoch=current.active_epoch,
                suite_id=bundle_suite_id,
                ts=ts,
            )

        # Legacy admin_pub: deprecated mismatch check ONLY, never a trust anchor.
        if admin_pub is not None:
            if not isinstance(admin_pub, SigningPublicKey) or (
                pinned_pub is not None and admin_pub.key_id_hex != pinned_pub.key_id_hex
            ):
                self._reject_policy_update(
                    norm_route,
                    "ADMIN_KEY_MISMATCH",
                    PolicyViolationError(
                        "Deprecated admin_pub argument is invalid or does not match the "
                        "store-pinned admin key; caller-supplied trust is never accepted"
                    ),
                    epoch=current.active_epoch,
                    suite_id=bundle.suite_id,
                    ts=ts,
                )

        if pinned_pub is None:
            self._reject_policy_update(
                norm_route,
                "NO_PINNED_ADMIN",
                PolicyViolationError(
                    f"Route {norm_route!r} has no store-pinned admin key (pre-hardening "
                    "legacy row); policy updates fail closed until the route is reprovisioned"
                ),
                epoch=current.active_epoch,
                suite_id=bundle.suite_id,
                ts=ts,
            )

        # Verify against the PINNED key with route binding, strict epoch and freshness.
        try:
            verified_policy = verify_policy_bundle(
                bundle,
                pinned_pub,
                route_id=norm_route,
                current_epoch=current.active_epoch,
                now_utc=ts,
                max_clock_skew=max_clock_skew,
            )
        except SignedPolicyError as exc:
            self._reject_policy_update(
                norm_route,
                exc.code,
                exc,
                epoch=current.active_epoch,
                suite_id=bundle.suite_id,
                ts=ts,
            )
        except AuthenticationError as exc:
            self._reject_policy_update(
                norm_route,
                "BUNDLE_AUTH_FAILED",
                exc,
                epoch=current.active_epoch,
                suite_id=bundle.suite_id,
                ts=ts,
            )

        # Atomic CAS inside BEGIN IMMEDIATE: re-check everything against the LIVE route.
        # Integrity failures inside the transaction (tampered live row, pin
        # binding mismatch, audit checkpoint failure) roll back and surface as typed
        # AuditIntegrityError + one REJECTED event with a stage-specific reason code.
        rejection: tuple[str, Exception, int] | None = None
        integrity_stage = "load"
        try:
            with self._lock, immediate_transaction(self._conn):
                live = self._load_route(norm_route)
                if live is None:
                    raise AdmissionError(f"Unknown route {norm_route!r}")
                integrity_stage = "pin"
                live_pinned = self._pinned_admin_pub(live)
                if live_pinned is None or live_pinned.key_id_hex != pinned_pub.key_id_hex:
                    rejection = (
                        "ADMIN_PIN_CHANGED",
                        PolicyViolationError(
                            "Store-pinned admin key changed outside the supported rotation path "
                            "(rotation is unsupported in this release; reprovision only)"
                        ),
                        live.active_epoch,
                    )
                elif live_pinned.key_id_hex in live.policy.revoked_key_ids:
                    rejection = (
                        "ADMIN_KEY_REVOKED",
                        PolicyViolationError(
                            "Admin signing key is revoked under current route policy"
                        ),
                        live.active_epoch,
                    )
                elif verified_policy.epoch <= live.active_epoch:
                    rejection = (
                        "EPOCH_ROLLBACK",
                        PolicyViolationError(
                            f"Policy rollback rejected: new epoch {verified_policy.epoch} "
                            f"<= active epoch {live.active_epoch}"
                        ),
                        live.active_epoch,
                    )
                elif verified_policy.epoch - live.active_epoch > MAX_EPOCH_STEP:
                    # Bounded jump, so one bundle cannot freeze governance at the
                    # epoch ceiling. Contiguity is deliberately NOT required.
                    rejection = (
                        "EPOCH_JUMP_TOO_LARGE",
                        SignedPolicyError(
                            "EPOCH_JUMP_TOO_LARGE",
                            f"Policy epoch jump {live.active_epoch} -> {verified_policy.epoch} "
                            f"exceeds MAX_EPOCH_STEP={MAX_EPOCH_STEP}",
                        ),
                        live.active_epoch,
                    )
                elif verified_policy.policy_id != live.policy.policy_id:
                    rejection = (
                        "POLICY_ID_CHANGE",
                        PolicyViolationError(
                            f"Policy update cannot change policy_id {live.policy.policy_id!r} "
                            f"to {verified_policy.policy_id!r} (continuity)"
                        ),
                        live.active_epoch,
                    )
                elif not live.policy.revoked_key_ids.issubset(verified_policy.revoked_key_ids):
                    rejection = (
                        "TOMBSTONE_DROP",
                        PolicyViolationError(
                            "Policy update cannot remove permanent revoked_key_ids tombstones"
                        ),
                        live.active_epoch,
                    )
                elif not live.policy.retired_suites.issubset(verified_policy.retired_suites):
                    rejection = (
                        "SUITE_RESURRECTION",
                        PolicyViolationError(
                            "Policy update cannot resurrect previously retired suites"
                        ),
                        live.active_epoch,
                    )
                elif (
                    verified_policy.required_context is not None
                    and verified_policy.required_context != live.expected_context
                ):
                    rejection = (
                        "CONTEXT_MISMATCH",
                        PolicyViolationError(
                            f"Policy required_context {verified_policy.required_context!r} mismatches "
                            f"route expected_context {live.expected_context!r}"
                        ),
                        live.active_epoch,
                    )

                if rejection is None:
                    # The checks above ran against the live row; before re-anchoring
                    # it, the live security state must match the latest chained anchor.
                    integrity_stage = "load"
                    anchor_error = self._route_anchor_error(live)
                    if anchor_error is not None:
                        raise AuditIntegrityError(anchor_error)
                    cur = self._conn.execute(
                        """
                        UPDATE routes
                        SET active_epoch = ?, policy_json = ?, updated_at = ?
                        WHERE route_id = ? AND active_epoch = ?
                        """,
                        (
                            verified_policy.epoch,
                            verified_policy.to_json(),
                            ts,
                            norm_route,
                            live.active_epoch,
                        ),
                    )
                    if cur.rowcount != 1:
                        rejection = (
                            "CAS_CONFLICT",
                            AdmissionError(f"Concurrent policy CAS conflict on route {norm_route!r}"),
                            live.active_epoch,
                        )
                    else:
                        integrity_stage = "audit"
                        AuditLedger.append_event_in_tx(
                            self._conn,
                            route_id=norm_route,
                            action="APPLY_POLICY",
                            outcome="ACCEPTED",
                            epoch=verified_policy.epoch,
                            msg_id_hex=self._route_state_digest(
                                live, active_epoch=verified_policy.epoch, policy=verified_policy
                            ),
                            suite_id=bundle.suite_id,
                            detail_hash=verified_policy.policy_hash_hex(),
                            ts_utc=ts,
                            max_events_per_route=self._max_events_per_route,
                            governance=True,
                        )
        except AuditIntegrityError as exc:
            integrity_code = {
                "load": "ROUTE_RECORD_INTEGRITY",
                "pin": "ADMIN_PIN_INTEGRITY",
            }.get(integrity_stage, "AUDIT_CHAIN_INTEGRITY")
            self._reject_policy_update(
                norm_route,
                integrity_code,
                exc,
                epoch=current.active_epoch,
                suite_id=bundle_suite_id,
                ts=ts,
            )

        if rejection is not None:
            code, rej_exc, epoch = rejection
            self._reject_policy_update(
                norm_route, code, rej_exc, epoch=epoch, suite_id=bundle.suite_id, ts=ts
            )
        return verified_policy

    def suspend_route(self, route_id: str, reason: str, *, now_utc: int | None = None) -> None:
        """Suspend admission on a route (fail-closed) and record a hashed audit entry."""
        self._set_route_status(route_id, ROUTE_STATUS_SUSPENDED, "SUSPEND_ROUTE", reason, now_utc)

    def resume_route(self, route_id: str, reason: str, *, now_utc: int | None = None) -> None:
        """Resume admission on a suspended route and record a hashed audit entry."""
        self._set_route_status(route_id, ROUTE_STATUS_ACTIVE, "RESUME_ROUTE", reason, now_utc)

    def _set_route_status(
        self,
        route_id: str,
        target_status: str,
        action: str,
        reason: str,
        now_utc: int | None,
    ) -> None:
        """Set route status and chain a governance event carrying the route-state anchor.

        RESUME requires the live row to match its latest chained anchor; otherwise
        one REJECTED event (`ROUTE_STATE_INTEGRITY`, reserved security channel) is committed
        and typed `AuditIntegrityError` is raised. SUSPEND is a safety action and is never
        blocked by an anchor mismatch, but on a mismatching row it records the event WITHOUT
        a new anchor (`msg_id_hex=""`) so the tampered state is not laundered into the chain.
        """
        norm_route = validate_route_id(route_id)
        if not isinstance(reason, str) or not is_utf8_encodable(reason):
            raise AdmissionError("reason must be valid UTF-8 text")
        ts = _require_now(now_utc)
        refused: tuple[str, int] | None = None
        with self._lock, immediate_transaction(self._conn):
            current = self._load_route(norm_route)
            if current is None:
                raise AdmissionError(f"Unknown route {norm_route!r}")
            anchor_error = self._route_anchor_error(current)
            if anchor_error is not None and target_status != ROUTE_STATUS_SUSPENDED:
                refused = (anchor_error, current.active_epoch)  # nothing written in this tx
            else:
                self._conn.execute(
                    "UPDATE routes SET status = ?, updated_at = ? WHERE route_id = ?",
                    (target_status, ts, norm_route),
                )
                AuditLedger.append_event_in_tx(
                    self._conn,
                    route_id=norm_route,
                    action=action,
                    outcome=target_status,
                    epoch=current.active_epoch,
                    msg_id_hex=(
                        self._route_state_digest(current, status=target_status)
                        if anchor_error is None
                        else ""
                    ),
                    suite_id=0,
                    detail_hash=hash_detail(reason),
                    ts_utc=ts,
                    max_events_per_route=self._max_events_per_route,
                    governance=True,
                )
        if refused is not None:
            # Committed in its OWN transaction before raising (same pattern as
            # `_reject_policy_update`), so the rejection event survives the raise.
            error_text, epoch = refused
            try:
                with self._lock, immediate_transaction(self._conn):
                    AuditLedger.append_event_in_tx(
                        self._conn,
                        route_id=norm_route,
                        action=action,
                        outcome="REJECTED",
                        epoch=epoch,
                        suite_id=0,
                        detail_hash=hash_detail("ROUTE_STATE_INTEGRITY"),
                        ts_utc=ts,
                        max_events_per_route=self._max_events_per_route,
                        security_reserved=True,
                    )
            except Exception as audit_exc:
                raise AuditIntegrityError(error_text) from audit_exc
            raise AuditIntegrityError(error_text)

    def _record_preauth_invalid(
        self,
        route_id: str,
        reason_bucket: str,
        msg_id_hex: str,
        epoch: int | None,
        suite_id: int | None,
        now_utc: int,
    ) -> AdmissionResult:
        """Count an unauthenticated rejection in the O(1) bounded counters (no chain row)."""
        with self._lock, immediate_transaction(self._conn):
            AuditLedger.increment_invalid_in_tx(
                self._conn,
                route_id=route_id,
                reason_bucket=reason_bucket,
                ts_utc=now_utc,
            )
        return AdmissionResult(
            outcome=AdmissionOutcome.INVALID,
            seq=None,
            msg_id_hex=msg_id_hex,
            audit_seq=None,
            epoch=epoch,
            suite_id=suite_id,
            reason=reason_bucket,
        )

    def admit_bytes(
        self,
        route_id: str,
        envelope_bytes: bytes,
        *,
        recipient_key: EncryptionKeyPair,
        sender_pub: SigningPublicKey,
        msg_id_hex: str | None = None,
        issued_at: int | None = None,
        expires_at: int | None = None,
        now_utc: int | None = None,
        max_clock_skew: int = 300,
    ) -> AdmissionResult:
        """Verify, authorize under live DB policy, and atomically admit an envelope.

        Dedup identity: EXCLUSIVELY the full 64-hex `header_hash` of the ciphertext.
        PQEV1 is ciphertext-scoped — re-sealing the same plaintext produces a fresh
        `header_hash` (new KEM randomness) and is admitted as a NEW message; only
        byte-identical replay yields DUPLICATE. The caller `msg_id_hex` parameter is
        DEPRECATED: it is format-validated but otherwise IGNORED and never influences
        dedup, conflict, quarantine, audit identity or the returned result.

        Library trust boundary (documented, not fixed): `now_utc` /
        `max_clock_skew` (and the PQEV1 `issued_at`/`expires_at` metadata) are
        CALLER-CONTROLLED. The store defaults `now_utc` to real time, but a direct library
        caller can pass artificial values to weaken expiry/freshness enforcement.
        Production integrations MUST NOT expose these parameters to untrusted callers.
        """
        if _require_int(max_clock_skew, "max_clock_skew") < 0:
            raise AdmissionError(f"max_clock_skew must be >= 0, got {max_clock_skew}")
        norm_route = validate_route_id(route_id)
        now = _require_now(now_utc)
        # Strict integer metadata (no bool/float coercion); range is checked at commit.
        if issued_at is not None:
            _require_int(issued_at, "issued_at")
        if expires_at is not None:
            _require_int(expires_at, "expires_at")
        _validate_caller_msg_id(msg_id_hex)  # deprecated metadata: validated, never used

        with self._lock:
            snapshot = self._load_route(norm_route, verify_anchor=True)
        if snapshot is None:
            raise AdmissionError(f"Unknown route {norm_route!r}")

        if snapshot.status != ROUTE_STATUS_ACTIVE:
            with self._lock, immediate_transaction(self._conn):
                live_s = self._load_route(norm_route, verify_anchor=True)
                if live_s is None:
                    raise AdmissionError(f"Unknown route {norm_route!r}")
                if live_s.status != ROUTE_STATUS_ACTIVE:
                    # Nothing is parsed or authenticated yet, so the rejection is an
                    # O(1) counter increment (bucket ROUTE_SUSPENDED), not a chained row.
                    AuditLedger.increment_invalid_in_tx(
                        self._conn,
                        route_id=norm_route,
                        reason_bucket="ROUTE_SUSPENDED",
                        ts_utc=now,
                    )
                    return AdmissionResult(
                        outcome=AdmissionOutcome.SUSPENDED,
                        seq=None,
                        msg_id_hex="",
                        audit_seq=None,
                        epoch=live_s.active_epoch,
                        reason="ROUTE_SUSPENDED",
                    )
                snapshot = live_s

        # 1. Inspect framing outside writer lock
        try:
            info = inspect_envelope(envelope_bytes)
        except EnvelopeFormatError:
            return self._record_preauth_invalid(
                norm_route,
                "FORMAT_ERROR",
                "",
                snapshot.active_epoch,
                None,
                now,
            )

        # The ONLY dedup/conflict/quarantine/audit identity is the full header hash.
        resolved_msg_id = info.header_hash.hex()
        suite_id = int(info.suite.suite_id)

        # 2. Enforce route sender/recipient/context binding before decrypting
        if info.sender_id_hex != snapshot.sender_id or sender_pub.key_id_hex != snapshot.sender_id:
            return self._record_preauth_invalid(
                norm_route,
                "SENDER_MISMATCH",
                resolved_msg_id,
                snapshot.active_epoch,
                suite_id,
                now,
            )
        if info.recipient_id_hex != snapshot.recipient_id or recipient_key.key_id_hex != snapshot.recipient_id:
            return self._record_preauth_invalid(
                norm_route,
                "RECIPIENT_MISMATCH",
                resolved_msg_id,
                snapshot.active_epoch,
                suite_id,
                now,
            )
        if info.context != snapshot.expected_context.encode("utf-8"):
            return self._record_preauth_invalid(
                norm_route,
                "CONTEXT_MISMATCH",
                resolved_msg_id,
                snapshot.active_epoch,
                suite_id,
                now,
            )

        # 3. Evaluate the live policy snapshot EXPLICITLY before any cryptographic
        # verification. A violation here is unauthenticated input (open_envelope also checks
        # policy before the signature), so it is an O(1) counter, never a chained row.
        try:
            snapshot.policy.check_open(
                suite_id,
                info.sender_id_hex,
                info.recipient_id_hex,
                info.context,
                archive_read=False,
            )
        except PolicyViolationError:
            return self._record_preauth_invalid(
                norm_route,
                "POLICY_VIOLATION",
                resolved_msg_id,
                snapshot.active_epoch,
                suite_id,
                now,
            )

        # 4. Verify signature, policy snapshot, and decrypt outside writer lock
        try:
            plaintext, verified_info = open_envelope(
                envelope_bytes,
                recipient=recipient_key,
                sender=sender_pub,
                expected_context=snapshot.expected_context,
                policy=snapshot.policy,
                archive_read=False,
            )
        except PolicyViolationError:
            # open_envelope checks policy before the signature: still unauthenticated.
            return self._record_preauth_invalid(
                norm_route,
                "POLICY_VIOLATION",
                resolved_msg_id,
                snapshot.active_epoch,
                suite_id,
                now,
            )
        except EnvelopeFormatError:
            return self._record_preauth_invalid(
                norm_route,
                "FORMAT_ERROR",
                resolved_msg_id,
                snapshot.active_epoch,
                suite_id,
                now,
            )
        except KeyValidationError:
            return self._record_preauth_invalid(
                norm_route,
                "KEY_MISMATCH",
                resolved_msg_id,
                snapshot.active_epoch,
                suite_id,
                now,
            )
        except AuthenticationError:
            return self._record_preauth_invalid(
                norm_route,
                "AUTH_FAILED",
                resolved_msg_id,
                snapshot.active_epoch,
                suite_id,
                now,
            )
        except DecryptionError:
            return self._record_preauth_invalid(
                norm_route,
                "DECRYPT_FAILED",
                resolved_msg_id,
                snapshot.active_epoch,
                suite_id,
                now,
            )

        # 5. Atomic commit inside BEGIN IMMEDIATE: re-check live route/policy/timestamps (closes TOCTOU)
        payload_sha3 = hashlib.sha3_256(plaintext).hexdigest()
        eff_issued = 0 if issued_at is None else int(issued_at)
        eff_expires = 0 if expires_at is None else int(expires_at)

        with self._lock, immediate_transaction(self._conn):
            live = self._load_route(norm_route, verify_anchor=True)
            if live is None:
                raise AdmissionError(f"Unknown route {norm_route!r}")
            if live.status != ROUTE_STATUS_ACTIVE:
                audit_seq = AuditLedger.append_event_in_tx(
                    self._conn,
                    route_id=norm_route,
                    action="ADMIT",
                    outcome=AdmissionOutcome.SUSPENDED.value,
                    epoch=live.active_epoch,
                    msg_id_hex=resolved_msg_id,
                    suite_id=int(verified_info.suite.suite_id),
                    detail_hash=hash_detail("ROUTE_SUSPENDED"),
                    ts_utc=now,
                    max_events_per_route=self._max_events_per_route,
                )
                return AdmissionResult(
                    outcome=AdmissionOutcome.SUSPENDED,
                    seq=None,
                    msg_id_hex=resolved_msg_id,
                    audit_seq=audit_seq,
                    epoch=live.active_epoch,
                    suite_id=int(verified_info.suite.suite_id),
                    reason="ROUTE_SUSPENDED",
                )

            if (
                verified_info.sender_id_hex != live.sender_id
                or verified_info.recipient_id_hex != live.recipient_id
                or verified_info.context != live.expected_context.encode("utf-8")
            ):
                audit_seq = AuditLedger.append_event_in_tx(
                    self._conn,
                    route_id=norm_route,
                    action="ADMIT",
                    outcome=AdmissionOutcome.INVALID.value,
                    epoch=live.active_epoch,
                    msg_id_hex=resolved_msg_id,
                    suite_id=int(verified_info.suite.suite_id),
                    detail_hash=hash_detail("ROUTE_BINDING_CHANGED"),
                    ts_utc=now,
                    max_events_per_route=self._max_events_per_route,
                )
                return AdmissionResult(
                    outcome=AdmissionOutcome.INVALID,
                    seq=None,
                    msg_id_hex=resolved_msg_id,
                    audit_seq=audit_seq,
                    epoch=live.active_epoch,
                    suite_id=int(verified_info.suite.suite_id),
                    reason="ROUTE_BINDING_CHANGED",
                )

            try:
                live.policy.check_open(
                    int(verified_info.suite.suite_id),
                    verified_info.sender_id_hex,
                    verified_info.recipient_id_hex,
                    verified_info.context,
                    archive_read=False,
                )
            except PolicyViolationError:
                audit_seq = AuditLedger.append_event_in_tx(
                    self._conn,
                    route_id=norm_route,
                    action="ADMIT",
                    outcome=AdmissionOutcome.INVALID.value,
                    epoch=live.active_epoch,
                    msg_id_hex=resolved_msg_id,
                    suite_id=int(verified_info.suite.suite_id),
                    detail_hash=hash_detail("POLICY_VIOLATION_COMMIT"),
                    ts_utc=now,
                    max_events_per_route=self._max_events_per_route,
                )
                return AdmissionResult(
                    outcome=AdmissionOutcome.INVALID,
                    seq=None,
                    msg_id_hex=resolved_msg_id,
                    audit_seq=audit_seq,
                    epoch=live.active_epoch,
                    suite_id=int(verified_info.suite.suite_id),
                    reason="POLICY_VIOLATION",
                )

            ts_err = _validate_timestamps(
                issued_at=issued_at,
                expires_at=expires_at,
                now_utc=now,
                max_clock_skew=max_clock_skew,
            )
            if ts_err is not None:
                audit_seq = AuditLedger.append_event_in_tx(
                    self._conn,
                    route_id=norm_route,
                    action="ADMIT",
                    outcome=AdmissionOutcome.INVALID.value,
                    epoch=live.active_epoch,
                    msg_id_hex=resolved_msg_id,
                    suite_id=int(verified_info.suite.suite_id),
                    detail_hash=hash_detail(ts_err),
                    ts_utc=now,
                    max_events_per_route=self._max_events_per_route,
                )
                return AdmissionResult(
                    outcome=AdmissionOutcome.INVALID,
                    seq=None,
                    msg_id_hex=resolved_msg_id,
                    audit_seq=audit_seq,
                    epoch=live.active_epoch,
                    suite_id=int(verified_info.suite.suite_id),
                    reason=ts_err,
                )

            # 6. Inbox deduplication / conflict check (ONLY after auth + live policy + timestamps pass)
            existing = self._conn.execute(
                "SELECT seq, payload_sha3 FROM inbox WHERE route_id = ? AND msg_id_hex = ?",
                (norm_route, resolved_msg_id),
            ).fetchone()

            if existing is None:
                cur = self._conn.execute(
                    """
                    INSERT INTO inbox (
                        route_id, msg_id_hex, sender_id, suite_id,
                        issued_at, expires_at, payload_sha3, payload, admitted_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        norm_route,
                        resolved_msg_id,
                        verified_info.sender_id_hex,
                        int(verified_info.suite.suite_id),
                        eff_issued,
                        eff_expires,
                        payload_sha3,
                        sqlite3.Binary(plaintext),
                        now,
                    ),
                )
                inbox_seq = cur.lastrowid
                assert inbox_seq is not None
                audit_seq = AuditLedger.append_event_in_tx(
                    self._conn,
                    route_id=norm_route,
                    action="ADMIT",
                    outcome=AdmissionOutcome.ACCEPTED.value,
                    epoch=live.active_epoch,
                    msg_id_hex=resolved_msg_id,
                    suite_id=int(verified_info.suite.suite_id),
                    detail_hash=payload_sha3,
                    ts_utc=now,
                    max_events_per_route=self._max_events_per_route,
                    rollup_detail_hash=_ADMIT_PAYLOAD_ROLLUP_DETAIL,
                )
                return AdmissionResult(
                    outcome=AdmissionOutcome.ACCEPTED,
                    seq=int(inbox_seq),
                    msg_id_hex=resolved_msg_id,
                    audit_seq=audit_seq,
                    epoch=live.active_epoch,
                    suite_id=int(verified_info.suite.suite_id),
                    payload_sha3=payload_sha3,
                )

            original_seq = _strict_col_int(existing["seq"], "inbox", "seq")
            original_sha3 = _strict_col_text(existing["payload_sha3"], "inbox", "payload_sha3")
            if original_sha3 == payload_sha3:
                audit_seq = AuditLedger.append_event_in_tx(
                    self._conn,
                    route_id=norm_route,
                    action="ADMIT",
                    outcome=AdmissionOutcome.DUPLICATE.value,
                    epoch=live.active_epoch,
                    msg_id_hex=resolved_msg_id,
                    suite_id=int(verified_info.suite.suite_id),
                    detail_hash=payload_sha3,
                    ts_utc=now,
                    max_events_per_route=self._max_events_per_route,
                    rollup_detail_hash=_ADMIT_PAYLOAD_ROLLUP_DETAIL,
                )
                return AdmissionResult(
                    outcome=AdmissionOutcome.DUPLICATE,
                    seq=original_seq,
                    msg_id_hex=resolved_msg_id,
                    audit_seq=audit_seq,
                    epoch=live.active_epoch,
                    suite_id=int(verified_info.suite.suite_id),
                    payload_sha3=payload_sha3,
                )

            # Conflict: preserve original inbox row and record bounded quarantine metadata
            q_count_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM quarantine WHERE route_id = ?",
                (norm_route,),
            ).fetchone()
            q_count = int(q_count_row["cnt"]) if q_count_row is not None else 0
            if q_count < self._max_quarantine_per_route:
                self._conn.execute(
                    """
                    INSERT INTO quarantine (
                        route_id, msg_id_hex, original_sha3, conflicting_sha3, recorded_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (norm_route, resolved_msg_id, original_sha3, payload_sha3, now),
                )
            audit_seq = AuditLedger.append_event_in_tx(
                self._conn,
                route_id=norm_route,
                action="ADMIT",
                outcome=AdmissionOutcome.CONFLICT.value,
                epoch=live.active_epoch,
                msg_id_hex=resolved_msg_id,
                suite_id=int(verified_info.suite.suite_id),
                detail_hash=payload_sha3,
                ts_utc=now,
                max_events_per_route=self._max_events_per_route,
                rollup_detail_hash=_ADMIT_PAYLOAD_ROLLUP_DETAIL,
            )
            return AdmissionResult(
                outcome=AdmissionOutcome.CONFLICT,
                seq=original_seq,
                msg_id_hex=resolved_msg_id,
                audit_seq=audit_seq,
                epoch=live.active_epoch,
                suite_id=int(verified_info.suite.suite_id),
                payload_sha3=payload_sha3,
                reason="PAYLOAD_CONFLICT",
            )

    def poll_inbox(
        self,
        route_id: str,
        *,
        after_seq: int = 0,
        limit: int = 100,
    ) -> list[InboxRecord]:
        """Return committed inbox records for `route_id` strictly after `after_seq`."""
        if limit < 1:
            return []
        norm_route = validate_route_id(route_id)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, route_id, msg_id_hex, sender_id, suite_id,
                       issued_at, expires_at, payload_sha3, payload, admitted_at
                FROM inbox
                WHERE route_id = ? AND seq > ?
                ORDER BY seq ASC
                LIMIT ?
                """,
                (norm_route, _clamp_store_int(after_seq), _clamp_store_int(limit)),
            ).fetchall()
        # Strict storage-class reads (no int()/str()/bytes() coercion of tampered rows).
        return [
            InboxRecord(
                seq=_strict_col_int(r["seq"], "inbox", "seq"),
                route_id=_strict_col_text(r["route_id"], "inbox", "route_id"),
                msg_id_hex=_strict_col_text(r["msg_id_hex"], "inbox", "msg_id_hex"),
                sender_id=_strict_col_text(r["sender_id"], "inbox", "sender_id"),
                suite_id=_strict_col_int(r["suite_id"], "inbox", "suite_id"),
                issued_at=_strict_col_int(r["issued_at"], "inbox", "issued_at"),
                expires_at=_strict_col_int(r["expires_at"], "inbox", "expires_at"),
                payload_sha3=_strict_col_text(r["payload_sha3"], "inbox", "payload_sha3"),
                payload=_strict_col_blob(r["payload"], "inbox", "payload"),
                admitted_at=_strict_col_int(r["admitted_at"], "inbox", "admitted_at"),
            )
            for r in rows
        ]

    def list_quarantine(
        self,
        route_id: str,
        *,
        after_seq: int = 0,
        limit: int = 100,
    ) -> list[QuarantineRecord]:
        """Return bounded conflict-quarantine entries for `route_id`."""
        if limit < 1:
            return []
        norm_route = validate_route_id(route_id)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, route_id, msg_id_hex, original_sha3, conflicting_sha3, recorded_at
                FROM quarantine
                WHERE route_id = ? AND seq > ?
                ORDER BY seq ASC
                LIMIT ?
                """,
                (norm_route, _clamp_store_int(after_seq), _clamp_store_int(limit)),
            ).fetchall()
        return [
            QuarantineRecord(
                seq=_strict_col_int(r["seq"], "quarantine", "seq"),
                route_id=_strict_col_text(r["route_id"], "quarantine", "route_id"),
                msg_id_hex=_strict_col_text(r["msg_id_hex"], "quarantine", "msg_id_hex"),
                original_sha3=_strict_col_text(r["original_sha3"], "quarantine", "original_sha3"),
                conflicting_sha3=_strict_col_text(r["conflicting_sha3"], "quarantine", "conflicting_sha3"),
                recorded_at=_strict_col_int(r["recorded_at"], "quarantine", "recorded_at"),
            )
            for r in rows
        ]


__all__ = [
    "ADMIN_PIN_BINDING_DOMAIN",
    "AdmissionOutcome",
    "AdmissionResult",
    "AdmissionStore",
    "InboxRecord",
    "MAX_CALLER_MSG_ID_LEN",
    "MAX_EPOCH_STEP",
    "MAX_STORE_INT",
    "QuarantineRecord",
    "ROUTE_STATUS_ACTIVE",
    "ROUTE_STATUS_SUSPENDED",
    "RouteRecord",
    "compute_admin_pin_binding",
]
