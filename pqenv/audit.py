"""Hash-chained, bounded SQLite audit ledger for pqenv admission and policy events.

Security properties:
- WAL mode + `PRAGMA synchronous=FULL` + `BEGIN IMMEDIATE` writer serialization.
- SHA3-256 hash chain over `(seq, ts_utc, route_id, action, outcome, epoch, msg_id_hex,
  suite_id, detail_hash, prev_hash)` with genesis `prev_hash = "0" * 64`.
- **In-DB head checkpoint:** table `audit_head` holds `(seq, head_hash)` for the chain
  head, updated in the SAME transaction as every appended event. `next_seq`/`prev_hash` are
  derived from the checkpoint (not `MAX(seq)`), and `verify_chain` cross-checks the
  checkpoint against the recomputed tail — so tail truncation followed by a laundering
  append leaves a detectable gap/checkpoint mismatch.
- **External anchor still required:** a determined DB writer can rewrite both the chain
  and the in-DB head checkpoint. The checkpoint raises the bar against accidental/casual
  tampering only; a signed/witnessed head anchor OUTSIDE the database remains a production
  deployment requirement. This is documented, not solved, here.
- `verify_chain` rejects non-INTEGER SQLite storage classes for numeric columns and maps any
  conversion failure to `valid=False`/`AuditIntegrityError` — never a raw `ValueError` and
  never a false "valid".
- Canonical token rule: route ids 1–128 chars, no controls; audit tokens/counter
  buckets bounded and REJECTED when overlong — never silently truncated or merged
  (truncation would merge distinct buckets and break attribution). `msg_id_hex` audit metadata is bounded to 128 chars.
- SQLite lock/busy errors map to the typed retryable `StoreBusyError`; transaction rollback
  failure recovery is explicit.
- Fixed-cardinality O(1) `invalid_rejection_counters` for unauthenticated/malformed frames.
- Per-route `max_events_per_route` cap with `audit_rollups` summary aggregation so audit
  saturation never starves inbox admission or policy updates.
- Never stores plaintext, private keys, or raw broker error strings.

Integrity hardening:
- **Fail-closed checkpoint/max-seq validation:** every append reads and
  validates the `audit_head` checkpoint BEFORE any quota decision (storage-class and
  64-hex format checks included) and cross-checks it against `MAX(seq)` of
  `audit_events`. A checkpoint rolled BACK behind existing events raises typed
  `AuditIntegrityError` ("checkpoint rollback detected — tampering suspected") instead of
  escaping a raw `sqlite3.IntegrityError` on the PRIMARY KEY collision; the event INSERT
  itself is additionally wrapped so `sqlite3.IntegrityError` can never escape untyped.
  (A checkpoint AHEAD of the events — tail deletion — keeps the designed behavior:
  the append proceeds and leaves a detectable sequence gap.)
- **Rejection events and reason codes survive quota saturation:** (a) appends
  flagged `security_reserved=True` (used by the store for every APPLY_POLICY/REJECTED
  governance rejection) bypass the normal per-route quota into a bounded reserved channel
  (`max_security_events_per_route`, default `MAX_SECURITY_EVENTS_PER_ROUTE`), so security
  rejections remain chain-linked event rows with their reason code; (b) the `audit_rollups`
  key includes `detail_hash`, so when any channel is exhausted the rollup preserves
  the event/rejection reason code instead of merging distinct reasons into one counter.
- **`verify_chain` cross-checks admin-pin bindings:**
  the provisioned-admin-pin binding digest (`compute_admin_pin_binding`) lives HERE in
  audit.py so both the admission governance path and `verify_chain` share one rule
  (`check_admin_pin_binding`) with no admission<->audit import cycle (admission already
  imports audit; audit never imports admission). When the database has a `routes` table
  with the pinning columns, `verify_chain` recomputes every provisioned row's binding
  digest and compares it to the chained PROVISION_ROUTE event: a simple routes-table pin
  swap yields `valid=False` (or typed `AuditIntegrityError` with `raise_on_error=True`)
  instead of false VALID. Standalone ledgers on databases without a routes table (or with
  a pre-pinning routes schema) skip the cross-check entirely — prior behavior preserved.
  DOCUMENTED RESIDUAL: a full consistent DB rewrite (routes row AND chain AND head
  checkpoint rewritten together) still verifies; an external signed/witnessed anchor
  remains a production requirement.
- **Governance channel:** `append_event_in_tx(..., governance=True)` always appends a
  chained row (no quota, no rollup). The store uses it for PROVISION_ROUTE,
  APPLY_POLICY/ACCEPTED, SUSPEND_ROUTE and RESUME_ROUTE, so a saturated per-route quota can
  never turn a signed kill switch into a rollup counter. Governance events are gated by
  the admin signature/token, so this channel is not reachable by unauthenticated traffic.
- **Route-state anchor:** every governance event stores, in its chained `msg_id_hex`
  column, a domain-separated length-prefixed SHA3-256 digest over the route's security
  state (`compute_route_state_digest`: route_id, sender_id, recipient_id, expected_context,
  status, active_epoch, canonical policy hash). `verify_chain` (and the admission store on
  every admission / governance use) compares the live `routes` row with the LATEST anchored
  governance event, so a direct SQL rewrite of those columns is detected. Rows whose stored
  `policy_json` cannot be parsed are not re-reported here: every loader already fails
  closed on them with a typed `AuditIntegrityError`. Routes with no anchored event (written
  by the pre-fix code) are skipped until their next governance event anchors them —
  documented legacy residual. A full consistent rewrite remains the documented residual
  (see "External anchor still required" above).
- `detail_hash` uses the strict ASCII 64-hex rule (no internal whitespace).
- Audit tokens and `msg_id_hex` reject Unicode Cc/Cf/Cs/Zl/Zp code points.
- **Transaction ownership:** `immediate_transaction` tracks the transactions it owns; a nested use on the
  same connection raises `NestedTransactionError` (and so rolls the outer transaction
  back as a unit) instead of silently rolling back the outer transaction and committing
  the inner one. Un-owned stale transactions are still recovered.
- **Reserved governance actions:** the public `append_event` refuses the governance action names on a database
  that has a `routes` table (an admission store), so the ledger API cannot squat a route's
  PROVISION_ROUTE binding or forge a route-state anchor. Standalone ledgers are unchanged.
- **Bounded rollups:** at most `MAX_ROLLUP_KEYS_PER_ROUTE` distinct rollup keys per route; further
  keys aggregate into one `_OVERFLOW` row (counts are never dropped). Rollups and
  invalid-rejection counters are NOT covered by the hash chain (not tamper-evident).
- **COMMIT failure:** a failing COMMIT is rolled back before the typed error is raised, so the write
  transaction (and the SQLite write lock) is never left open.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .errors import AuditIntegrityError, PQEnvError, PolicyViolationError
from .policy import (
    PeerPolicy,
    has_unsafe_identifier_chars,
    normalize_hex64,
    validate_route_id,
)

GENESIS_PREV_HASH = "0" * 64
AUDIT_HASH_DOMAIN = b"pqenv-v1-audit:"
MAX_REASON_BUCKETS_PER_ROUTE = 64
OVERFLOW_REASON_BUCKET = "_OVERFLOW"
MAX_AUDIT_TOKEN_LEN = 64
MAX_AUDIT_MSG_ID_LEN = 128

MAX_ROLLUP_KEYS_PER_ROUTE = 256
"""Distinct `audit_rollups` keys per route before aggregation into one overflow row."""

_GOVERNANCE_ACTIONS_SORTED: tuple[str, str, str, str] = (
    "APPLY_POLICY",
    "PROVISION_ROUTE",
    "RESUME_ROUTE",
    "SUSPEND_ROUTE",
)  # exactly 4: `latest_route_state_anchor` uses a static 4-placeholder SQL statement

GOVERNANCE_ACTIONS = frozenset(_GOVERNANCE_ACTIONS_SORTED)
"""Audit actions written only by the admission store's governance paths."""

ROUTE_STATE_DOMAIN = b"pqenv-v1-route-state:"
"""Domain separator for the route-state anchor digest."""

_ROUTE_STATE_COLUMNS = frozenset(
    {"route_id", "sender_id", "recipient_id", "expected_context", "status", "active_epoch", "policy_json"}
)

MAX_SECURITY_EVENTS_PER_ROUTE = 256
"""Reserved per-route channel cap for `security_reserved` appends.

Security rejection events (e.g. every APPLY_POLICY/REJECTED governance rejection) bypass
the normal per-route quota into this reserved channel so they remain chain-linked event
rows carrying their reason code even under quota saturation. The channel is bounded so a
rejection flood cannot grow the audit table without limit; once exhausted, further
security events roll up WITH their reason code preserved in the rollup key.
"""

PROVISION_ROUTE_ACTION = "PROVISION_ROUTE"
"""Audit action string of the route-provisioning event that anchors the admin-pin binding."""

ADMIN_PIN_BINDING_DOMAIN = b"pqenv-v1-admin-pin-binding:"
"""Domain separator for the provisioned-admin-pin binding digest."""


def compute_admin_pin_binding(
    route_id: str,
    admin_key_id: str,
    admin_pub_json: str,
    provision_policy_hash_hex: str,
) -> str:
    """Chain-verifiable binding digest for the store-pinned admin trust anchor.

    Domain-separated SHA3-256 over length-prefixed (route_id, admin_key_id,
    admin_pub_json, provision_policy_hash_hex). `AdmissionStore.provision_route` stores
    this digest as the PROVISION_ROUTE audit event's `detail_hash`, anchoring the pin
    (and the initial policy hash) in the hash chain; `check_admin_pin_binding` recomputes
    it from the live routes row and compares it to the chained event, so a simple
    routes-table pin swap breaks the binding. A full consistent DB rewrite (chain
    included) remains undetectable without an external signed/witnessed anchor —
    documented residual. Defined in audit.py (not admission.py) so `verify_chain` and the
    governance path share one implementation without an import cycle.
    """
    parts = (
        route_id.encode("utf-8"),
        admin_key_id.encode("ascii"),
        admin_pub_json.encode("utf-8"),
        provision_policy_hash_hex.encode("ascii"),
    )
    digest = hashlib.sha3_256()
    digest.update(ADMIN_PIN_BINDING_DOMAIN)
    for part in parts:
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.hexdigest()


def check_admin_pin_binding(
    *,
    route_id: str,
    admin_key_id: object,
    admin_pub_json: object,
    provision_policy_hash: object,
    chained_detail_hash: object,
) -> str | None:
    """Cross-check one live routes row against its chained PROVISION_ROUTE binding.

    Shared by the admission governance path (`_verify_admin_pin_binding`) and
    `AuditLedger.verify_chain` so both enforce exactly one rule. Returns `None` when the
    row is consistent — including rows with NULL admin columns, which carry no usable pin
    and already fail closed at governance with `NO_PINNED_ADMIN` (no takeover path exists
    for them, so the cross-check skips them). Returns an error string on: non-TEXT storage
    class in the pin columns, a missing binding anchor (NULL `provision_policy_hash` while
    a pin is present — legacy row from before the binding was introduced, or column
    tampering), a missing chained
    PROVISION_ROUTE event, a non-TEXT chained detail hash, or a digest mismatch
    (pin swap suspected). `chained_detail_hash=None` means no chained PROVISION_ROUTE
    event exists for the route.
    """
    if admin_key_id is None or admin_pub_json is None:
        return None  # no usable pin; governance fails closed separately (NO_PINNED_ADMIN)
    if not isinstance(admin_key_id, str) or not isinstance(admin_pub_json, str):
        return (
            f"Route {route_id!r} admin pin columns have non-TEXT storage class; "
            "DB tampering suspected"
        )
    if provision_policy_hash is None:
        return (
            f"Route {route_id!r} has a pinned admin key but no provision binding anchor "
            "(legacy row from before the binding was introduced, or column tampering); "
            "governance fails closed"
        )
    if not isinstance(provision_policy_hash, str):
        return (
            f"Route {route_id!r} provision_policy_hash has non-TEXT storage class; "
            "DB tampering suspected"
        )
    if chained_detail_hash is None:
        return (
            f"Route {route_id!r} has a pinned admin key but no chained PROVISION_ROUTE "
            "binding event (DB tampering suspected)"
        )
    if not isinstance(chained_detail_hash, str):
        return (
            f"Route {route_id!r} chained PROVISION_ROUTE detail_hash has non-TEXT storage "
            "class; DB tampering suspected"
        )
    expected = compute_admin_pin_binding(
        route_id, admin_key_id, admin_pub_json, provision_policy_hash
    )
    if chained_detail_hash != expected:
        return (
            f"Store-pinned admin key binding mismatch on route {route_id!r} "
            "(pin swap outside the supported rotation path; DB tampering suspected)"
        )
    return None


def compute_route_state_digest(
    *,
    route_id: str,
    sender_id: str,
    recipient_id: str,
    expected_context: str,
    status: str,
    active_epoch: int,
    policy_hash_hex: str,
) -> str:
    """Route-state anchor digest stored in governance events' `msg_id_hex`.

    Domain-separated SHA3-256 over length-prefixed UTF-8 fields; the epoch is encoded as a
    fixed 8-byte big-endian unsigned integer. The admin-pin columns are deliberately NOT
    included: they are bound by `compute_admin_pin_binding` on the PROVISION_ROUTE event.
    """
    digest = hashlib.sha3_256()
    digest.update(ROUTE_STATE_DOMAIN)
    for text in (route_id, sender_id, recipient_id, expected_context, status, policy_hash_hex):
        part = text.encode("utf-8")
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    digest.update(int(active_epoch).to_bytes(8, "big", signed=False))
    return digest.hexdigest()


def check_route_state_anchor(
    *,
    route_id: str,
    sender_id: object,
    recipient_id: object,
    expected_context: object,
    status: object,
    active_epoch: object,
    policy_hash_hex: str,
    anchored_digest: str | None,
) -> str | None:
    """Compare a live routes row with its latest chained route-state anchor.

    Shared by `AdmissionStore` (on every admission and governance use) and
    `AuditLedger.verify_chain`. Returns `None` if consistent or if no anchor exists (legacy
    route written by pre-fix code; documented residual), else an error string.
    """
    if anchored_digest is None:
        return None
    texts: list[str] = []
    for name, value in (
        ("sender_id", sender_id),
        ("recipient_id", recipient_id),
        ("expected_context", expected_context),
        ("status", status),
    ):
        if not isinstance(value, str):
            return f"Route {route_id!r} column {name!r} has non-TEXT storage class; route state tampering suspected"
        texts.append(value)
    if isinstance(active_epoch, bool) or not isinstance(active_epoch, int) or not (0 <= active_epoch < 2**63):
        return f"Route {route_id!r} active_epoch is not a valid INTEGER; route state tampering suspected"
    sender_s, recipient_s, context_s, status_s = texts
    try:
        live = compute_route_state_digest(
            route_id=route_id,
            sender_id=sender_s,
            recipient_id=recipient_s,
            expected_context=context_s,
            status=status_s,
            active_epoch=active_epoch,
            policy_hash_hex=policy_hash_hex,
        )
    except UnicodeEncodeError:
        return f"Route {route_id!r} state is not UTF-8 encodable; route state tampering suspected"
    if live != anchored_digest:
        return (
            f"Route state mismatch on route {route_id!r}: the live routes row differs from the "
            "latest chained governance anchor (sender/recipient/context/status/epoch/policy "
            "changed outside the governance path; DB tampering suspected)"
        )
    return None


class NestedTransactionError(PQEnvError):
    """`immediate_transaction` entered while it already owns a transaction on the same
    connection. Raised instead of silently rolling back the outer transaction."""


class AuditInputError(PQEnvError):
    """Invalid audit input (token/bucket/id) rejected at the audit boundary.

    Raised instead of truncating or merging overlong values.
    """


class StoreBusyError(PQEnvError):
    """Retryable SQLite lock/busy contention mapped from `sqlite3.OperationalError`.

    Callers may retry the operation with backoff. The effective busy timeout is 5000 ms
    (`PRAGMA busy_timeout=5000` in `configure_sqlite_connection`).
    """


def _is_lock_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _map_operational_error(exc: sqlite3.OperationalError) -> PQEnvError:
    """Map a SQLite operational error to a typed pqenv error."""
    if _is_lock_error(exc):
        return StoreBusyError(
            f"SQLite lock/busy contention (retryable, effective busy_timeout=5000ms): {exc}"
        )
    return AuditInputError(f"SQLite operational error: {exc}")


def hash_detail(detail: str | bytes) -> str:
    """Compute a fixed 64-char SHA3-256 hex digest for non-secret audit context."""
    raw = detail.encode("utf-8") if isinstance(detail, str) else bytes(detail)
    return hashlib.sha3_256(raw).hexdigest()


def _validate_hex64(value: str, field_name: str) -> str:
    """Strict 64-hex: strip/lower, then an ASCII `[0-9a-f]{64}` full match."""
    norm = normalize_hex64(value)
    if norm is None:
        raise AuditInputError(f"{field_name} must be a 64-char hex SHA3-256 digest")
    return norm


def _has_controls(value: str) -> bool:
    """Control, format, surrogate or line/paragraph-separator code points."""
    return has_unsafe_identifier_chars(value)


def _validate_token(value: str, field_name: str, *, max_len: int = MAX_AUDIT_TOKEN_LEN) -> str:
    """Validate a bounded audit token; overlong/empty/control values are REJECTED.

    Unlike the pre-hardening `_sanitize_token`, this never truncates: silent truncation
    merged distinct counter buckets and broke audit attribution.
    """
    if not isinstance(value, str):
        raise AuditInputError(f"{field_name} must be a string, got {type(value).__name__}")
    cleaned = value.strip()
    if not cleaned:
        raise AuditInputError(f"{field_name} must not be empty")
    if _has_controls(cleaned):
        raise AuditInputError(f"{field_name} must not contain control characters")
    if len(cleaned) > max_len:
        raise AuditInputError(
            f"{field_name} exceeds maximum length {max_len} (got {len(cleaned)}); "
            "overlong audit tokens are rejected, not truncated"
        )
    return cleaned


def _validate_route_token(route_id: str) -> str:
    """Apply the canonical route-id rule, mapped to an audit-typed error."""
    try:
        return validate_route_id(route_id)
    except PolicyViolationError as exc:
        raise AuditInputError(str(exc)) from exc


def _validate_msg_id_token(msg_id_hex: str) -> str:
    """Bound audit `msg_id_hex` metadata: stripped/lowered, <=128 chars, no controls.

    The admission path always passes the authenticated full 64-hex `header_hash` here;
    caller-supplied message ids never reach this field (they are not audit identity).
    """
    if not isinstance(msg_id_hex, str):
        raise AuditInputError(f"msg_id_hex must be a string, got {type(msg_id_hex).__name__}")
    norm = msg_id_hex.strip().lower()
    if _has_controls(norm):
        raise AuditInputError("msg_id_hex must not contain control characters")
    if len(norm) > MAX_AUDIT_MSG_ID_LEN:
        raise AuditInputError(
            f"msg_id_hex exceeds maximum length {MAX_AUDIT_MSG_ID_LEN} (got {len(norm)})"
        )
    return norm


def compute_audit_entry_hash(
    *,
    seq: int,
    ts_utc: int,
    route_id: str,
    action: str,
    outcome: str,
    epoch: int,
    msg_id_hex: str,
    suite_id: int,
    detail_hash: str,
    prev_hash: str,
) -> str:
    """Compute canonical domain-separated SHA3-256 entry hash for one audit row."""
    canonical = json.dumps(
        {
            "seq": seq,
            "ts_utc": ts_utc,
            "route_id": route_id,
            "action": action,
            "outcome": outcome,
            "epoch": epoch,
            "msg_id_hex": msg_id_hex,
            "suite_id": suite_id,
            "detail_hash": detail_hash,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha3_256(AUDIT_HASH_DOMAIN + canonical).hexdigest()


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """Immutable hash-chained audit ledger entry."""

    seq: int
    ts_utc: int
    route_id: str
    action: str
    outcome: str
    epoch: int
    msg_id_hex: str
    suite_id: int
    detail_hash: str
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True, slots=True)
class InvalidCounter:
    """O(1) bounded counter for pre-authentication / malformed frame rejections."""

    route_id: str
    reason_bucket: str
    count: int
    last_ts: int


@dataclass(frozen=True, slots=True)
class AuditRollup:
    """Bounded summary counter for audit events beyond `max_events_per_route`.

    `detail_hash` is part of the rollup key: the event/rejection reason code
    survives quota saturation instead of being merged into one aggregate counter.
    """

    route_id: str
    action: str
    outcome: str
    count: int
    last_ts: int
    detail_hash: str = ""


@dataclass(frozen=True, slots=True)
class AuditChainStatus:
    """Result of full gapless sequence + SHA3-256 hash chain verification."""

    valid: bool
    total_events: int
    head_seq: int
    head_hash: str
    error: str | None = None


def configure_sqlite_connection(conn: sqlite3.Connection) -> None:
    """Apply hardened SQLite pragmas (`WAL`, `synchronous=FULL`, `busy_timeout`).

    Note: `busy_timeout=5000` (5 s) is the EFFECTIVE lock wait; it overrides the 30 s
    connect timeout. Lock/busy failures surface as typed `StoreBusyError`.
    """
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")


def _recover_stale_transaction(conn: sqlite3.Connection) -> None:
    """Explicit rollback recovery: clear a transaction left open by a failed
    rollback so subsequent operations do not fail with 'cannot start a transaction within
    a transaction'. Raises `StoreBusyError` if the connection cannot be recovered."""
    if not conn.in_transaction:
        return
    try:
        conn.execute("ROLLBACK")
    except sqlite3.Error as exc:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        if conn.in_transaction:
            raise StoreBusyError(
                f"SQLite connection stuck in a transaction and rollback recovery failed: {exc}"
            ) from exc


_OWNED_TX_LOCK = threading.Lock()
_OWNED_TX: set[int] = set()
"""`id()` of connections on which `immediate_transaction`/`verify_chain` currently own an
open transaction. Entries are always removed in a `finally` block."""


def _claim_transaction(conn: sqlite3.Connection) -> None:
    """Mark `conn` as owned, or raise `NestedTransactionError` if already owned."""
    key = id(conn)
    with _OWNED_TX_LOCK:
        if key in _OWNED_TX:
            raise NestedTransactionError(
                "Nested pqenv transaction on the same SQLite connection; the outer transaction "
                "is rolled back as a unit instead of being silently discarded"
            )
        _OWNED_TX.add(key)


def _release_transaction(conn: sqlite3.Connection) -> None:
    with _OWNED_TX_LOCK:
        _OWNED_TX.discard(id(conn))


def _rollback_or_raise(conn: sqlite3.Connection, original: BaseException) -> None:
    """Protected ROLLBACK; raise typed `StoreBusyError` if the connection stays stuck."""
    if not conn.in_transaction:
        return
    try:
        conn.execute("ROLLBACK")
    except sqlite3.Error as rb_exc:
        # Rollback itself failed: attempt recovery, then surface a typed error chaining
        # both failures instead of leaving the connection stuck.
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        if conn.in_transaction:
            raise StoreBusyError(
                "ROLLBACK failed and connection remains in a transaction; "
                f"original error: {original!r}; rollback error: {rb_exc!r}"
            ) from original


@contextmanager
def immediate_transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Execute a `BEGIN IMMEDIATE` single-writer SQLite transaction.

    Hardening: lock/busy `OperationalError`s map to typed `StoreBusyError`; a stale
    open transaction is rolled back on entry (explicit recovery); the ROLLBACK itself is
    protected so a double fault cannot leave the connection stuck silently.

    A transaction opened here is tracked as OWNED. Entering again on the same
    connection while it is owned raises `NestedTransactionError` (the outer body then fails
    and is rolled back as a unit). Only an un-owned stale transaction is recovered.
    If COMMIT fails, the transaction is rolled back before the typed error is
    raised (lock/busy -> `StoreBusyError`, any other SQLite error -> `AuditInputError`).
    """
    _claim_transaction(conn)
    try:
        _recover_stale_transaction(conn)
        try:
            conn.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            raise _map_operational_error(exc) from exc
        try:
            yield
        except BaseException as body_exc:
            _rollback_or_raise(conn, body_exc)
            raise
        if conn.in_transaction:
            try:
                conn.execute("COMMIT")
            except sqlite3.Error as exc:
                _rollback_or_raise(conn, exc)
                if isinstance(exc, sqlite3.OperationalError):
                    raise _map_operational_error(exc) from exc
                raise AuditInputError(
                    f"SQLite COMMIT failed and the transaction was rolled back: {exc}"
                ) from exc
    finally:
        _release_transaction(conn)


class AuditLedger:
    """Append-only SHA3-256 hash-chained SQLite audit ledger with bounded per-route caps."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        max_events_per_route: int = 10000,
        _shared_conn: sqlite3.Connection | None = None,
        _shared_lock: threading.RLock | None = None,
    ) -> None:
        if max_events_per_route < 1:
            raise ValueError(f"max_events_per_route must be >= 1, got {max_events_per_route}")
        self._db_path = str(db_path)
        self._max_events_per_route = int(max_events_per_route)
        self._owns_conn = _shared_conn is None
        self._lock = _shared_lock if _shared_lock is not None else threading.RLock()
        if _shared_conn is not None:
            self._conn = _shared_conn
        else:
            self._conn = sqlite3.connect(
                self._db_path,
                timeout=30.0,
                isolation_level=None,
                check_same_thread=False,
            )
            configure_sqlite_connection(self._conn)
        with self._lock, immediate_transaction(self._conn):
            self.init_schema(self._conn)

    @property
    def max_events_per_route(self) -> int:
        return self._max_events_per_route

    def close(self) -> None:
        """Close the underlying SQLite connection if owned by this instance."""
        if self._owns_conn:
            with self._lock:
                self._conn.close()

    def __enter__(self) -> AuditLedger:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    @staticmethod
    def init_schema(conn: sqlite3.Connection) -> None:
        """Create audit tables and indexes idempotently, including the head checkpoint.

        Migration: on a pre-hardening database (events exist, no `audit_head` row), the
        checkpoint is initialized from the current tail inside the caller's transaction.
        """
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                ts_utc INTEGER NOT NULL,
                route_id TEXT NOT NULL,
                action TEXT NOT NULL,
                outcome TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                msg_id_hex TEXT NOT NULL,
                suite_id INTEGER NOT NULL,
                detail_hash TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_events_route_seq ON audit_events(route_id, seq)"
        )
        # Fast lookup of a route's latest governance (route-state anchor) event.
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_events_route_action_seq "
            "ON audit_events(route_id, action, seq)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS invalid_rejection_counters (
                route_id TEXT NOT NULL,
                reason_bucket TEXT NOT NULL,
                count INTEGER NOT NULL,
                last_ts INTEGER NOT NULL,
                PRIMARY KEY (route_id, reason_bucket)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_rollups (
                route_id TEXT NOT NULL,
                action TEXT NOT NULL,
                outcome TEXT NOT NULL,
                detail_hash TEXT NOT NULL DEFAULT '',
                count INTEGER NOT NULL,
                last_ts INTEGER NOT NULL,
                PRIMARY KEY (route_id, action, outcome, detail_hash)
            )
            """
        )
        # Migration for older DBs: rebuild audit_rollups with the reason-preserving
        # key (route_id, action, outcome, detail_hash). Existing counters are
        # kept under an empty reason code. Idempotent: skipped once detail_hash exists.
        rollup_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(audit_rollups)").fetchall()}
        if "detail_hash" not in rollup_cols:
            conn.execute("ALTER TABLE audit_rollups RENAME TO audit_rollups_pre_ws11")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_rollups (
                    route_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail_hash TEXT NOT NULL DEFAULT '',
                    count INTEGER NOT NULL,
                    last_ts INTEGER NOT NULL,
                    PRIMARY KEY (route_id, action, outcome, detail_hash)
                )
                """
            )
            conn.execute(
                """
                INSERT INTO audit_rollups (route_id, action, outcome, detail_hash, count, last_ts)
                SELECT route_id, action, outcome, '', count, last_ts FROM audit_rollups_pre_ws11
                """
            )
            conn.execute("DROP TABLE audit_rollups_pre_ws11")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_head (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                seq INTEGER NOT NULL,
                head_hash TEXT NOT NULL
            )
            """
        )
        head = conn.execute("SELECT seq FROM audit_head WHERE id = 1").fetchone()
        if head is None:
            tail = conn.execute(
                "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if tail is None:
                conn.execute(
                    "INSERT INTO audit_head (id, seq, head_hash) VALUES (1, 0, ?)",
                    (GENESIS_PREV_HASH,),
                )
            else:
                # One-time migration of a pre-hardening DB: anchor at the current tail.
                conn.execute(
                    "INSERT INTO audit_head (id, seq, head_hash) VALUES (1, ?, ?)",
                    (int(tail["seq"]), str(tail["entry_hash"])),
                )

    @staticmethod
    def _head_checkpoint_in_tx(conn: sqlite3.Connection) -> tuple[int, str]:
        """Return `(seq, head_hash)` from the in-DB head checkpoint (caller holds the write tx).

        Fail-closed: a missing checkpoint row on a non-empty chain, a
        storage-class confusion (TEXT/REAL in the INTEGER/TEXT columns), or a malformed
        head hash all indicate tampering and raise `AuditIntegrityError` rather than
        silently re-deriving from `MAX(seq)` (which would launder tail truncation)
        or feeding garbage into the next entry hash.
        """
        row = conn.execute(
            "SELECT seq, head_hash, typeof(seq) AS seq_type, typeof(head_hash) AS hash_type "
            "FROM audit_head WHERE id = 1"
        ).fetchone()
        if row is None:
            any_event = conn.execute("SELECT 1 FROM audit_events LIMIT 1").fetchone()
            if any_event is not None:
                raise AuditIntegrityError(
                    "audit_head checkpoint row missing on a non-empty chain (tampering suspected)"
                )
            return 0, GENESIS_PREV_HASH
        if str(row["seq_type"]) != "integer" or str(row["hash_type"]) != "text":
            raise AuditIntegrityError(
                "audit_head checkpoint storage-class confusion "
                f"(seq typeof={row['seq_type']!r}, head_hash typeof={row['hash_type']!r}); "
                "tampering suspected"
            )
        head_hash = row["head_hash"]
        if not isinstance(head_hash, str) or len(head_hash) != 64:
            raise AuditIntegrityError(
                "audit_head checkpoint head_hash is not a 64-char hex digest (tampering suspected)"
            )
        try:
            bytes.fromhex(head_hash)
        except ValueError as exc:
            raise AuditIntegrityError(
                "audit_head checkpoint head_hash is not valid hexadecimal (tampering suspected)"
            ) from exc
        return int(row["seq"]), head_hash

    @staticmethod
    def _rollup_in_tx(
        conn: sqlite3.Connection,
        route_id: str,
        action: str,
        outcome: str,
        detail_hash: str,
        ts: int,
    ) -> None:
        """Increment the bounded rollup counter (caller holds `BEGIN IMMEDIATE`).

        The rollup key includes `detail_hash`, so the event/rejection reason code
        is preserved under saturation instead of being merged into one aggregate counter.

        At most `MAX_ROLLUP_KEYS_PER_ROUTE` distinct keys per route; a new key beyond
        that aggregates into one `(_OVERFLOW, _OVERFLOW, hash_detail("_OVERFLOW"))` row, so
        the table is bounded per route and no count is ever dropped.
        """
        existing = conn.execute(
            "SELECT 1 FROM audit_rollups WHERE route_id = ? AND action = ? AND outcome = ? "
            "AND detail_hash = ?",
            (route_id, action, outcome, detail_hash),
        ).fetchone()
        if existing is None:
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_rollups WHERE route_id = ?", (route_id,)
            ).fetchone()
            if cnt_row is not None and int(cnt_row["cnt"]) >= MAX_ROLLUP_KEYS_PER_ROUTE:
                action = OVERFLOW_REASON_BUCKET
                outcome = OVERFLOW_REASON_BUCKET
                detail_hash = hash_detail(OVERFLOW_REASON_BUCKET)
        conn.execute(
            """
            INSERT INTO audit_rollups (route_id, action, outcome, detail_hash, count, last_ts)
            VALUES (?, ?, ?, ?, 1, ?)
            ON CONFLICT(route_id, action, outcome, detail_hash)
            DO UPDATE SET count = count + 1, last_ts = excluded.last_ts
            """,
            (route_id, action, outcome, detail_hash, ts),
        )

    @staticmethod
    def append_event_in_tx(
        conn: sqlite3.Connection,
        route_id: str,
        action: str,
        outcome: str,
        epoch: int,
        msg_id_hex: str = "",
        suite_id: int = 0,
        detail_hash: str | None = None,
        ts_utc: int | None = None,
        *,
        max_events_per_route: int = 10000,
        security_reserved: bool = False,
        max_security_events_per_route: int = MAX_SECURITY_EVENTS_PER_ROUTE,
        governance: bool = False,
        rollup_detail_hash: str | None = None,
    ) -> int:
        """Append an event or roll up if the applicable quota is full (caller holds `BEGIN IMMEDIATE`).

        `governance=True` (store governance events only) always appends a chained
        row: no quota applies and the event never rolls up. `rollup_detail_hash`, if
        given, replaces `detail_hash` in the rollup key when the event rolls up (the store
        passes a fixed reason code for ADMIT payload outcomes so rollups stay bounded and
        never carry payload digests).

        The in-DB head checkpoint (`audit_head`) is updated in the SAME transaction as the
        inserted event; `next_seq`/`prev_hash` derive from the checkpoint, not `MAX(seq)`
        (so tail truncation cannot be laundered by a later append).

        The checkpoint is read and validated BEFORE any quota decision and
        cross-checked against `MAX(seq)`; a checkpoint rolled back behind existing events
        raises typed `AuditIntegrityError` (fail-closed) instead of escaping a raw
        `sqlite3.IntegrityError`, and the INSERT itself is wrapped so an integrity error
        can never escape untyped.

        `security_reserved=True` appends (governance rejections) bypass the normal
        per-route quota into a bounded reserved channel so they remain chain-linked event
        rows carrying their reason code; when any channel is exhausted the rollup key
        includes `detail_hash` so the reason code survives saturation.
        """
        norm_route = _validate_route_token(route_id)
        norm_action = _validate_token(action, "action")
        norm_outcome = _validate_token(outcome, "outcome")
        norm_msg_id = _validate_msg_id_token(msg_id_hex)
        norm_detail = (
            GENESIS_PREV_HASH
            if detail_hash is None
            else _validate_hex64(detail_hash, "detail_hash")
        )
        ts = int(time.time()) if ts_utc is None else int(ts_utc)
        rollup_detail = (
            norm_detail
            if rollup_detail_hash is None
            else _validate_hex64(rollup_detail_hash, "rollup_detail_hash")
        )

        # Fail-closed checkpoint validation BEFORE any quota decision: a
        # rolled-back or type-confused audit_head must surface a typed AuditIntegrityError
        # on EVERY append path, including saturated routes that would otherwise only roll up.
        head_seq, prev_hash = AuditLedger._head_checkpoint_in_tx(conn)
        max_row = conn.execute("SELECT MAX(seq) AS max_seq FROM audit_events").fetchone()
        max_seq = int(max_row["max_seq"]) if max_row is not None and max_row["max_seq"] is not None else 0
        if head_seq < max_seq:
            raise AuditIntegrityError(
                f"audit_head checkpoint seq={head_seq} is behind existing events "
                f"(max seq={max_seq}); checkpoint rollback detected — tampering suspected "
                "(fail-closed)"
            )

        if governance:
            # Governance events (admin-signed / admin-token gated) are always chained.
            pass
        elif security_reserved:
            # Reserved channel for security rejection events — bypasses the normal
            # route quota so governance rejections stay chain-linked event rows.
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_events "
                "WHERE route_id = ? AND action = ? AND outcome = ?",
                (norm_route, norm_action, norm_outcome),
            ).fetchone()
            reserved_used = int(cnt_row["cnt"]) if cnt_row is not None else 0
            if reserved_used >= max_security_events_per_route:
                AuditLedger._rollup_in_tx(conn, norm_route, norm_action, norm_outcome, rollup_detail, ts)
                return 0
        else:
            row_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_events WHERE route_id = ?",
                (norm_route,),
            ).fetchone()
            current_for_route = int(row_count["cnt"]) if row_count is not None else 0
            if current_for_route >= max_events_per_route:
                AuditLedger._rollup_in_tx(conn, norm_route, norm_action, norm_outcome, rollup_detail, ts)
                return 0

        next_seq = head_seq + 1

        entry_hash = compute_audit_entry_hash(
            seq=next_seq,
            ts_utc=ts,
            route_id=norm_route,
            action=norm_action,
            outcome=norm_outcome,
            epoch=int(epoch),
            msg_id_hex=norm_msg_id,
            suite_id=int(suite_id),
            detail_hash=norm_detail,
            prev_hash=prev_hash,
        )
        try:
            conn.execute(
                """
                INSERT INTO audit_events (
                    seq, ts_utc, route_id, action, outcome, epoch,
                    msg_id_hex, suite_id, detail_hash, prev_hash, entry_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_seq,
                    ts,
                    norm_route,
                    norm_action,
                    norm_outcome,
                    int(epoch),
                    norm_msg_id,
                    int(suite_id),
                    norm_detail,
                    prev_hash,
                    entry_hash,
                ),
            )
        except sqlite3.IntegrityError as exc:
            # Defense in depth: an integrity constraint failure on the event INSERT
            # (e.g. a seq collision) must never escape as a raw sqlite3 error.
            raise AuditIntegrityError(
                f"audit event insert failed with an integrity constraint at seq={next_seq} "
                f"(checkpoint/sequence collision — tampering suspected): {exc}"
            ) from exc
        # Head checkpoint updated in the same transaction as the event insert.
        conn.execute(
            """
            INSERT INTO audit_head (id, seq, head_hash) VALUES (1, ?, ?)
            ON CONFLICT(id) DO UPDATE SET seq = excluded.seq, head_hash = excluded.head_hash
            """,
            (next_seq, entry_hash),
        )
        return next_seq

    @staticmethod
    def _has_routes_table(conn: sqlite3.Connection) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'routes'"
        ).fetchone()
        return row is not None

    @staticmethod
    def latest_route_state_anchor(conn: sqlite3.Connection, route_id: str) -> str | None:
        """Return the route-state digest of the route's latest anchored governance event.

        Governance events carry the route-state digest in `msg_id_hex`; rejection
        events and events written by pre-fix code carry `""` and are not anchors. Returns
        `None` if the route has no anchored event (legacy route).
        """
        row = conn.execute(
            "SELECT msg_id_hex FROM audit_events "
            "WHERE route_id = ? AND action IN (?, ?, ?, ?) AND msg_id_hex != '' "
            "ORDER BY seq DESC LIMIT 1",
            (route_id, *_GOVERNANCE_ACTIONS_SORTED),
        ).fetchone()
        if row is None:
            return None
        value = row["msg_id_hex"]
        if not isinstance(value, str):
            raise AuditIntegrityError(
                f"Route {route_id!r} governance anchor has non-TEXT storage class (tampering suspected)"
            )
        return value

    @staticmethod
    def increment_invalid_in_tx(
        conn: sqlite3.Connection,
        route_id: str,
        reason_bucket: str,
        ts_utc: int | None = None,
    ) -> int:
        """Increment O(1) bounded invalid counter (caller holds `BEGIN IMMEDIATE`).

        Overlong/empty/control bucket names are REJECTED with `AuditInputError` instead of
        being truncated into a merged bucket.
        """
        norm_route = _validate_route_token(route_id)
        bucket = _validate_token(reason_bucket, "reason_bucket")
        ts = int(time.time()) if ts_utc is None else int(ts_utc)

        existing = conn.execute(
            "SELECT count FROM invalid_rejection_counters WHERE route_id = ? AND reason_bucket = ?",
            (norm_route, bucket),
        ).fetchone()
        if existing is None:
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM invalid_rejection_counters WHERE route_id = ?",
                (norm_route,),
            ).fetchone()
            bucket_count = int(cnt_row["cnt"]) if cnt_row is not None else 0
            if bucket_count >= MAX_REASON_BUCKETS_PER_ROUTE:
                bucket = OVERFLOW_REASON_BUCKET

        conn.execute(
            """
            INSERT INTO invalid_rejection_counters (route_id, reason_bucket, count, last_ts)
            VALUES (?, ?, 1, ?)
            ON CONFLICT(route_id, reason_bucket)
            DO UPDATE SET count = count + 1, last_ts = excluded.last_ts
            """,
            (norm_route, bucket, ts),
        )
        updated = conn.execute(
            "SELECT count FROM invalid_rejection_counters WHERE route_id = ? AND reason_bucket = ?",
            (norm_route, bucket),
        ).fetchone()
        assert updated is not None
        return int(updated["count"])

    def append_event(
        self,
        route_id: str,
        action: str,
        outcome: str,
        epoch: int,
        msg_id_hex: str = "",
        suite_id: int = 0,
        detail_hash: str | None = None,
        ts_utc: int | None = None,
        *,
        security_reserved: bool = False,
        max_security_events_per_route: int = MAX_SECURITY_EVENTS_PER_ROUTE,
    ) -> int:
        """Atomically append an audit event (or roll up if the applicable quota is full).

        `security_reserved=True` routes the append through the bounded reserved security
        channel instead of the normal per-route quota.

        On an admission-store database (one with a `routes` table) the governance
        action names (`GOVERNANCE_ACTIONS`) are reserved for the store's own governance
        paths and are rejected here with `AuditInputError`; otherwise a ledger caller could
        squat a future route's PROVISION_ROUTE binding or forge a route-state anchor.
        """
        with self._lock, immediate_transaction(self._conn):
            if (
                isinstance(action, str)
                and action.strip() in GOVERNANCE_ACTIONS
                and self._has_routes_table(self._conn)
            ):
                raise AuditInputError(
                    f"Audit action {action.strip()!r} is reserved for admission-store governance "
                    "on this database"
                )
            return self.append_event_in_tx(
                self._conn,
                route_id=route_id,
                action=action,
                outcome=outcome,
                epoch=epoch,
                msg_id_hex=msg_id_hex,
                suite_id=suite_id,
                detail_hash=detail_hash,
                ts_utc=ts_utc,
                max_events_per_route=self._max_events_per_route,
                security_reserved=security_reserved,
                max_security_events_per_route=max_security_events_per_route,
            )

    def increment_invalid(
        self,
        route_id: str,
        reason_bucket: str,
        ts_utc: int | None = None,
    ) -> int:
        """Atomically increment fixed-cardinality rejection counter for malformed/unauth inputs."""
        with self._lock, immediate_transaction(self._conn):
            return self.increment_invalid_in_tx(
                self._conn,
                route_id=route_id,
                reason_bucket=reason_bucket,
                ts_utc=ts_utc,
            )

    def list_events(
        self,
        route_id: str | None = None,
        after_seq: int = 0,
        limit: int = 100,
    ) -> list[AuditEvent]:
        """Return ordered `AuditEvent` entries after `after_seq`."""
        if limit < 1:
            return []
        norm_route = _validate_route_token(route_id) if route_id is not None else None
        with self._lock:
            if norm_route is None:
                rows = self._conn.execute(
                    """
                    SELECT seq, ts_utc, route_id, action, outcome, epoch,
                           msg_id_hex, suite_id, detail_hash, prev_hash, entry_hash
                    FROM audit_events
                    WHERE seq > ?
                    ORDER BY seq ASC
                    LIMIT ?
                    """,
                    (int(after_seq), int(limit)),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT seq, ts_utc, route_id, action, outcome, epoch,
                           msg_id_hex, suite_id, detail_hash, prev_hash, entry_hash
                    FROM audit_events
                    WHERE route_id = ? AND seq > ?
                    ORDER BY seq ASC
                    LIMIT ?
                    """,
                    (norm_route, int(after_seq), int(limit)),
                ).fetchall()
        return [
            AuditEvent(
                seq=int(r["seq"]),
                ts_utc=int(r["ts_utc"]),
                route_id=str(r["route_id"]),
                action=str(r["action"]),
                outcome=str(r["outcome"]),
                epoch=int(r["epoch"]),
                msg_id_hex=str(r["msg_id_hex"]),
                suite_id=int(r["suite_id"]),
                detail_hash=str(r["detail_hash"]),
                prev_hash=str(r["prev_hash"]),
                entry_hash=str(r["entry_hash"]),
            )
            for r in rows
        ]

    def list_invalid_counters(self, route_id: str | None = None) -> list[InvalidCounter]:
        """Return O(1) pre-auth rejection counters."""
        norm_route = _validate_route_token(route_id) if route_id is not None else None
        with self._lock:
            if norm_route is None:
                rows = self._conn.execute(
                    """
                    SELECT route_id, reason_bucket, count, last_ts
                    FROM invalid_rejection_counters
                    ORDER BY route_id ASC, reason_bucket ASC
                    """
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT route_id, reason_bucket, count, last_ts
                    FROM invalid_rejection_counters
                    WHERE route_id = ?
                    ORDER BY reason_bucket ASC
                    """,
                    (norm_route,),
                ).fetchall()
        return [
            InvalidCounter(
                route_id=str(r["route_id"]),
                reason_bucket=str(r["reason_bucket"]),
                count=int(r["count"]),
                last_ts=int(r["last_ts"]),
            )
            for r in rows
        ]

    def list_rollups(self, route_id: str | None = None) -> list[AuditRollup]:
        """Return bounded summary rollup counters for saturated routes.

        Each rollup row carries its `detail_hash` reason code.
        """
        norm_route = _validate_route_token(route_id) if route_id is not None else None
        with self._lock:
            if norm_route is None:
                rows = self._conn.execute(
                    """
                    SELECT route_id, action, outcome, detail_hash, count, last_ts
                    FROM audit_rollups
                    ORDER BY route_id ASC, action ASC, outcome ASC, detail_hash ASC
                    """
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT route_id, action, outcome, detail_hash, count, last_ts
                    FROM audit_rollups
                    WHERE route_id = ?
                    ORDER BY action ASC, outcome ASC, detail_hash ASC
                    """,
                    (norm_route,),
                ).fetchall()
        return [
            AuditRollup(
                route_id=str(r["route_id"]),
                action=str(r["action"]),
                outcome=str(r["outcome"]),
                count=int(r["count"]),
                last_ts=int(r["last_ts"]),
                detail_hash=str(r["detail_hash"]),
            )
            for r in rows
        ]

    def verify_chain(self, *, raise_on_error: bool = False) -> AuditChainStatus:
        """Verify gapless `seq = 1..N`, recompute every SHA3-256 hash, and cross-check the
        in-DB head checkpoint.

        Hardening: numeric columns must have SQLite INTEGER storage class (REAL/TEXT
        type confusion is rejected); any conversion/recomputation failure maps
        to `valid=False` or `AuditIntegrityError`, never a raw `ValueError`; the head
        checkpoint must match the recomputed tail (tail truncation + laundering append
        leaves a detectable gap or checkpoint mismatch).

        When the database has a `routes` table with the pinning columns
        (`admin_key_id`, `admin_pub_json`, `provision_policy_hash`), every provisioned
        admin-pin binding is recomputed from the live row and compared to the chained
        PROVISION_ROUTE event — a simple routes-table pin swap yields `valid=False`
        (or typed `AuditIntegrityError` with `raise_on_error=True`) instead of false VALID.
        Databases without a routes table or with a pre-pinning routes schema skip the
        cross-check entirely, so standalone `AuditLedger` behavior is preserved.

        When the routes table has the route-state columns, every route with a
        chained governance anchor is recomputed from the live row and compared with its
        LATEST anchor (`check_route_state_anchor`); a direct rewrite of sender_id,
        recipient_id, expected_context, status, active_epoch or the policy yields
        `valid=False`. Rows with unparseable `policy_json` are skipped here (all loaders fail
        closed on them); unanchored legacy routes are skipped (documented residual).

        Residual risk (documented, not solved): a determined DB writer can rewrite the
        chain AND the head checkpoint AND the routes row consistently. An external
        signed/witnessed head anchor remains a production deployment requirement.
        """

        def _invalid(err: str, total: int, hseq: int, hhash: str) -> AuditChainStatus:
            if raise_on_error:
                raise AuditIntegrityError(err)
            return AuditChainStatus(
                valid=False, total_events=total, head_seq=hseq, head_hash=hhash, error=err
            )

        routes_rows: list[sqlite3.Row] = []
        provision_rows: list[sqlite3.Row] = []
        state_rows: list[sqlite3.Row] = []
        anchor_rows: list[sqlite3.Row] = []
        routes_fetch_error: str | None = None
        with self._lock:
            # Never silently roll back a transaction this module owns.
            _claim_transaction(self._conn)
            try:
                _recover_stale_transaction(self._conn)
                try:
                    self._conn.execute("BEGIN DEFERRED")
                except sqlite3.OperationalError as exc:
                    raise _map_operational_error(exc) from exc
                rows = self._conn.execute(
                    """
                    SELECT seq, ts_utc, route_id, action, outcome, epoch,
                           msg_id_hex, suite_id, detail_hash, prev_hash, entry_hash,
                           typeof(seq) AS seq_type, typeof(ts_utc) AS ts_type,
                           typeof(epoch) AS epoch_type, typeof(suite_id) AS suite_type
                    FROM audit_events
                    ORDER BY seq ASC
                    """
                ).fetchall()
                head_row = self._conn.execute(
                    "SELECT seq, head_hash, typeof(seq) AS seq_type FROM audit_head WHERE id = 1"
                ).fetchone()
                has_seq_tbl = self._conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'"
                ).fetchone()
                seq_row = (
                    self._conn.execute(
                        "SELECT seq FROM sqlite_sequence WHERE name = 'audit_events'"
                    ).fetchone()
                    if has_seq_tbl is not None
                    else None
                )
                # Snapshot live routes rows + chained PROVISION_ROUTE
                # bindings for the admin-pin cross-check, inside the same read snapshot.
                # Gated on the routes table AND the pinning columns existing, so standalone
                # ledgers and pre-pinning schemas keep their previous behavior.
                # Likewise snapshot the route-state columns and the governance
                # anchors (gated on the state columns existing).
                try:
                    has_routes = self._conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'routes'"
                    ).fetchone()
                    if has_routes is not None:
                        route_cols = {
                            str(r[1])
                            for r in self._conn.execute("PRAGMA table_info(routes)").fetchall()
                        }
                        if {
                            "route_id",
                            "admin_key_id",
                            "admin_pub_json",
                            "provision_policy_hash",
                        }.issubset(route_cols):
                            routes_rows = self._conn.execute(
                                "SELECT route_id, admin_key_id, admin_pub_json, "
                                "provision_policy_hash FROM routes"
                            ).fetchall()
                            provision_rows = self._conn.execute(
                                "SELECT route_id, detail_hash FROM audit_events "
                                "WHERE action = ? ORDER BY seq ASC",
                                (PROVISION_ROUTE_ACTION,),
                            ).fetchall()
                        if _ROUTE_STATE_COLUMNS.issubset(route_cols):
                            state_rows = self._conn.execute(
                                "SELECT route_id, sender_id, recipient_id, expected_context, "
                                "status, active_epoch, policy_json FROM routes"
                            ).fetchall()
                            anchor_rows = self._conn.execute(
                                "SELECT route_id, msg_id_hex FROM audit_events "
                                "WHERE action IN (?, ?, ?, ?) AND msg_id_hex != '' "
                                "ORDER BY seq ASC",
                                _GOVERNANCE_ACTIONS_SORTED,
                            ).fetchall()
                except sqlite3.Error as exc:
                    routes_fetch_error = str(exc)
            finally:
                try:
                    if self._conn.in_transaction:
                        self._conn.execute("COMMIT")
                finally:
                    _release_transaction(self._conn)

        expected_seq = 1
        expected_prev = GENESIS_PREV_HASH
        total = 0
        head_seq = 0
        head_hash = GENESIS_PREV_HASH

        for row in rows:
            # Storage-class checks first: never coerce a tampered type into a false valid.
            for col, tcol in (
                ("seq", "seq_type"),
                ("ts_utc", "ts_type"),
                ("epoch", "epoch_type"),
                ("suite_id", "suite_type"),
            ):
                if str(row[tcol]) != "integer":
                    return _invalid(
                        f"Non-INTEGER storage class for numeric column {col!r} at seq="
                        f"{row['seq']!r} (typeof={row[tcol]!r}); possible type-confusion tampering",
                        total,
                        head_seq,
                        head_hash,
                    )
            for col in (
                "route_id",
                "action",
                "outcome",
                "msg_id_hex",
                "detail_hash",
                "prev_hash",
                "entry_hash",
            ):
                if not isinstance(row[col], str):
                    return _invalid(
                        f"Non-TEXT storage class for column {col!r} at seq={row['seq']!r}",
                        total,
                        head_seq,
                        head_hash,
                    )
            seq = row["seq"]
            if seq != expected_seq:
                return _invalid(
                    f"Sequence gap detected: expected seq={expected_seq}, got seq={seq}",
                    total,
                    head_seq,
                    head_hash,
                )
            prev_hash = row["prev_hash"]
            if prev_hash != expected_prev:
                return _invalid(
                    f"Previous hash mismatch at seq={seq}", total, head_seq, head_hash
                )
            try:
                recomputed = compute_audit_entry_hash(
                    seq=seq,
                    ts_utc=row["ts_utc"],
                    route_id=row["route_id"],
                    action=row["action"],
                    outcome=row["outcome"],
                    epoch=row["epoch"],
                    msg_id_hex=row["msg_id_hex"],
                    suite_id=row["suite_id"],
                    detail_hash=row["detail_hash"],
                    prev_hash=prev_hash,
                )
            except Exception as exc:  # never let a raw conversion error escape
                return _invalid(
                    f"Hash recomputation failed at seq={seq}: {exc!r}",
                    total,
                    head_seq,
                    head_hash,
                )
            entry_hash = row["entry_hash"]
            if entry_hash != recomputed:
                return _invalid(
                    f"Entry hash mismatch at seq={seq}", total, head_seq, head_hash
                )
            total += 1
            head_seq = seq
            head_hash = entry_hash
            expected_seq += 1
            expected_prev = entry_hash

        # In-DB head checkpoint cross-check.
        if head_row is None:
            return _invalid(
                "audit_head checkpoint row missing", total, head_seq, head_hash
            )
        if str(head_row["seq_type"]) != "integer":
            return _invalid(
                f"Non-INTEGER storage class for audit_head.seq (typeof={head_row['seq_type']!r})",
                total,
                head_seq,
                head_hash,
            )
        if int(head_row["seq"]) != head_seq or str(head_row["head_hash"]) != head_hash:
            return _invalid(
                f"Head checkpoint mismatch: checkpoint(seq={head_row['seq']}) vs "
                f"recomputed tail(seq={head_seq}); possible tail truncation",
                total,
                head_seq,
                head_hash,
            )

        if seq_row is not None:
            try:
                assigned_max = int(seq_row["seq"])
            except (TypeError, ValueError) as exc:
                return _invalid(
                    f"sqlite_sequence value not an integer: {exc!r}", total, head_seq, head_hash
                )
            if assigned_max != head_seq:
                return _invalid(
                    f"Tail truncation detected: sqlite_sequence={assigned_max} != head_seq={head_seq}",
                    total,
                    head_seq,
                    head_hash,
                )

        # Cross-check every provisioned admin-pin binding against its
        # chained PROVISION_ROUTE event. Runs only when the chain itself verified, and only
        # when the routes snapshot was fetchable (no routes table / pre-pinning schema =>
        # empty snapshot => cross-check skipped, standalone behavior preserved).
        if routes_fetch_error is not None:
            return _invalid(
                f"routes table unreadable during admin-pin binding cross-check: {routes_fetch_error}",
                total,
                head_seq,
                head_hash,
            )
        provision_detail: dict[str, str] = {}
        for prow in provision_rows:
            rid = prow["route_id"]
            dh = prow["detail_hash"]
            if isinstance(rid, str) and isinstance(dh, str):
                # first chained PROVISION_ROUTE event per route wins (matches governance)
                provision_detail.setdefault(rid, dh)
        binding_errors: list[str] = []
        for rrow in routes_rows:
            rid = rrow["route_id"]
            if not isinstance(rid, str):
                binding_errors.append(f"routes.route_id has non-TEXT storage class: {rid!r}")
                continue
            err = check_admin_pin_binding(
                route_id=rid,
                admin_key_id=rrow["admin_key_id"],
                admin_pub_json=rrow["admin_pub_json"],
                provision_policy_hash=rrow["provision_policy_hash"],
                chained_detail_hash=provision_detail.get(rid),
            )
            if err is not None:
                binding_errors.append(err)
        if binding_errors:
            return _invalid(
                "Admin-pin binding cross-check failed: " + "; ".join(binding_errors),
                total,
                head_seq,
                head_hash,
            )

        # Compare every anchored route's live security state with the latest chained
        # governance anchor. Routes without an anchor (pre-fix DBs) are skipped (documented
        # legacy residual); rows whose policy_json cannot be parsed are skipped here because
        # every store loader already fails closed on them with a typed AuditIntegrityError.
        latest_anchor: dict[str, str] = {}
        for arow in anchor_rows:
            rid = arow["route_id"]
            digest = arow["msg_id_hex"]
            if isinstance(rid, str) and isinstance(digest, str):
                latest_anchor[rid] = digest  # rows are in seq order: the last one wins
        state_errors: list[str] = []
        for srow in state_rows:
            rid = srow["route_id"]
            if not isinstance(rid, str) or rid not in latest_anchor:
                continue
            policy_raw = srow["policy_json"]
            try:
                if not isinstance(policy_raw, str):
                    raise TypeError("policy_json is not TEXT")
                policy_hash = PeerPolicy.from_dict(json.loads(policy_raw)).policy_hash_hex()
            except Exception:
                continue  # unreadable row: loaders fail closed with AuditIntegrityError
            err = check_route_state_anchor(
                route_id=rid,
                sender_id=srow["sender_id"],
                recipient_id=srow["recipient_id"],
                expected_context=srow["expected_context"],
                status=srow["status"],
                active_epoch=srow["active_epoch"],
                policy_hash_hex=policy_hash,
                anchored_digest=latest_anchor[rid],
            )
            if err is not None:
                state_errors.append(err)
        if state_errors:
            return _invalid(
                "Route state anchor cross-check failed: " + "; ".join(state_errors),
                total,
                head_seq,
                head_hash,
            )

        return AuditChainStatus(
            valid=True,
            total_events=total,
            head_seq=head_seq,
            head_hash=head_hash,
            error=None,
        )


__all__ = [
    "ADMIN_PIN_BINDING_DOMAIN",
    "AUDIT_HASH_DOMAIN",
    "GENESIS_PREV_HASH",
    "GOVERNANCE_ACTIONS",
    "MAX_AUDIT_MSG_ID_LEN",
    "MAX_AUDIT_TOKEN_LEN",
    "MAX_REASON_BUCKETS_PER_ROUTE",
    "MAX_ROLLUP_KEYS_PER_ROUTE",
    "MAX_SECURITY_EVENTS_PER_ROUTE",
    "OVERFLOW_REASON_BUCKET",
    "PROVISION_ROUTE_ACTION",
    "ROUTE_STATE_DOMAIN",
    "AuditChainStatus",
    "AuditEvent",
    "AuditInputError",
    "AuditLedger",
    "AuditRollup",
    "InvalidCounter",
    "NestedTransactionError",
    "StoreBusyError",
    "check_admin_pin_binding",
    "check_route_state_anchor",
    "compute_admin_pin_binding",
    "compute_audit_entry_hash",
    "compute_route_state_digest",
    "configure_sqlite_connection",
    "hash_detail",
    "immediate_transaction",
]
