"""Untrusted Asynchronous Queue Broker, Transactional SQLite Outbox/Inbox, and Adversarial Simulator.

WARNING: Local research prototype only. Never use with real production keys or real traffic.

Queue-integrity hardening:
- Authenticated identity: dedup keys ONLY on the full envelope SHA3-256 (plus a
  header-hash conflict check). Broker `msg_id` is untrusted display metadata and
  never influences dedup, admission, or confirmation.
- Transactional outbox relay: PENDING rows are read, enqueued OUTSIDE the DB
  transaction, then marked PUBLISHED with a digest/version precondition.
  `recover_published` reconciles PUBLISHED rows at startup.
- Version fencing: outbox rows carry `envelope_sha3` + `version`; reissue is
  only allowed from PENDING/UNRESOLVED and increments the version; confirmation
  requires keyword `envelope_sha3`/`version` and normally PUBLISHED status.
- Endpoint confirmation: `QueueEndpoint` accepts an optional `OutboxPublisher`;
  every frame's raw digest must match the current outbox row before
  admission/confirmation; ADMITTED and safe duplicate redeliveries auto-confirm.
- Leases/retry/DLQ/quotas: bounded in-flight lease expiry with late-token
  rejection, exponential defer for transient policy/key/SQLite failures
  with bounded attempts, permanent dead-lettering for
  malformed/tamper/replay, bounded DLQ + broker depth quota, and
  catch-`Exception` containment at the consumer edge.
- `SqliteInboxAdmitter` requires an explicit `PeerPolicy` and legacy DB
  schemas are rejected with a typed `AdmissionError` (never silently migrated).

Concurrency and failure-handling hardening:
- Admit-vs-reissue: after a successful inbox admit the outbox row is
  RE-READ before confirming; a concurrent operator reissue never dead-letters
  the already-admitted frame and never produces a false CONFIRMED — the row is
  marked UNRESOLVED (which also blocks automatic re-relay, preventing a
  double admit of the reissued row), the processed broker copy is acked, and an honest
  ADMITTED_UNRESOLVED / DUPLICATE_UNRESOLVED outcome is returned. Atomic
  inbox+outbox confirmation is not feasible (separate SQLite databases by
  design), so re-read/fence + UNRESOLVED is used instead.
  TRANSIENT failures after the inbox has
  committed (post-admit/replay confirm + re-read retries, and fence reads on
  redelivery of an earlier-admitted frame) never dead-letter either —
  `_defer_without_dlq` retains the broker copy with backoff (row left
  PUBLISHED so exact redelivery can confirm on recovery), returns an honest
  ADMITTED_UNRESOLVED / DUPLICATE_UNRESOLVED / DEFERRED outcome appended to
  `deferred` (never `rejected`), and ignores the attempt count. The
  UNRESOLVED-row fence branch retains redeliveries while operator
  reconciliation is in progress (covers broker-ack failure after race
  handling); the ack result there is surfaced honestly in the outcome.
- Time base: ONE documented queue time base — seconds on the
  time.monotonic() scale. Explicit `now` values that are wall-clock epoch,
  non-finite, or negative are rejected with the typed QueueTimeBaseError at
  every broker/endpoint entry point instead of wedging leases/defers.
- PENDING crash window: PENDING-window defers bypass the
  attempts-exhausted check entirely — healthy frames are never dead-lettered
  merely for waiting on the relay. Operators heal via publish_pending or the
  reconcile_relay pass (startup + periodic; an operational requirement).
- Typed dedup: only ReplayAdmissionError (exact envelope-digest
  redelivery) may take the DUPLICATE_SAFE/auto-confirm path; any other
  AdmissionError (e.g. header-hash conflict) is REJECTED_ADMISSION, permanent,
  and never marks an outbox row CONFIRMED.
- Label hygiene: UntrustedQueueBroker.enqueue and
  OutboxPublisher.enqueue_envelope canonicalize/bound msg_id (1-128 chars;
  C0/C1 controls, bidi controls, ZWSP/zero-width chars and line/paragraph
  separators rejected with a typed AdmissionError); DeliveryOutcome and the
  admitted list carry sanitized labels only.
- Digest-first replay detection: `SqliteInboxAdmitter.admit` looks the envelope digest up BEFORE any
  policy/key/decrypt work, so an exact redelivery of an admitted frame is a
  typed replay even after a suite retirement or key rotation (the in-transaction
  re-check stays authoritative). `contains_digest()` exposes that lookup.
- Bounded UNRESOLVED-row fence: the fence keeps only frames it cannot classify, and
  only for `max_retention_attempts` polls; unrelated bytes are REJECTED_STALE,
  copies already in the inbox are acked as DUPLICATE_UNRESOLVED.
- Relay memory: relays are remembered per broker instance; `recover_published` skips
  rows relayed within a horizon, keeps broker headroom for fresh publishes, and
  `reconcile_relay` publishes PENDING rows first.
- Transaction safety: a failed COMMIT rolls back; every SQLite connection and the
  broker are guarded by a re-entrant lock (cross-thread use is serialized); a
  QueueRetryableError from admit() is checked against the inbox before the
  bounded-attempt DLQ path is taken.
- Single time source: each broker latches ONE time source (explicit `now` or the
  default monotonic clock) and rejects mixing; lease/backoff durations are
  bounded; with the default clock, ack/defer/dead-letter read the clock at call
  time (a lease that elapsed during admission makes the ack late); the backoff
  exponent is clamped (no OverflowError after ~1025 retained polls).
- Honest broker results, exact replays without an outbox are acked
  instead of dead-lettered, bounded histories, write methods
  return the row read inside their transaction, `enqueue_envelope`
  validates framing and suite, retention polls do not consume the
  delivery-attempt budget, and the demo driver does not rely on
  `assert` and seals its cutover frame to a key the inbox holds.

Delivery semantics (deliberate design choice): CONFIRMED means
"the recipient inbox recorded this envelope digest", not "the application
applied the plaintext". The plaintext is returned only on ADMITTED (and kept in
`QueueEndpoint.admitted`); every *_UNRESOLVED / DUPLICATE_* outcome carries
`plaintext=None`. Permanent failures of the outbox's own bytes leave the row
PUBLISHED (deliberate design choice).
"""

from __future__ import annotations

import hashlib
import math
import sqlite3
import tempfile
import threading
import time
import uuid
import weakref
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator, Protocol, runtime_checkable

from .envelope import EnvelopeInfo, inspect_envelope, open_envelope, seal_envelope
from .errors import (
    AdmissionError,
    AuthenticationError,
    DecryptionError,
    EnvelopeFormatError,
    KeyValidationError,
    PQEnvError,
    PolicyViolationError,
)
from .keys import (
    EncryptionKeyPair,
    SigningPublicKey,
    generate_encryption_keypair,
    generate_signing_keypair,
)
from .policy import PeerPolicy
from .suites import SuiteId

OUTBOX_STATUSES: frozenset[str] = frozenset(
    {"PENDING", "PUBLISHED", "CONFIRMED", "UNRESOLVED"}
)

# --- Hardening constants (bounded by construction) ----------------------------
DEFAULT_LEASE_SECONDS = 30.0
DEFAULT_MAX_DELIVERY_ATTEMPTS = 5
DEFAULT_DEFER_BASE_S = 1.0
DEFAULT_DEFER_CAP_S = 60.0
DEFAULT_MAX_BROKER_DEPTH = 1024
DEFAULT_MAX_DLQ_DEPTH = 256
MAX_MSG_LABEL_LEN = 128
# Lease/defer, backoff, history, relay-horizon and retention bounds.
MAX_LEASE_SECONDS = 86_400.0
MAX_DEFER_SECONDS = 86_400.0
DEFAULT_HISTORY_LIMIT = 4096
DEFAULT_RECOVER_HORIZON_S = DEFAULT_LEASE_SECONDS + DEFAULT_DEFER_CAP_S
DEFAULT_RETENTION_FACTOR = 4
_MAX_BACKOFF_EXPONENT = 62
_RELAY_LOG_CAP = 65_536

_OUTBOX_SCHEMA_VERSION = "pqenv-outbox-2"
_INBOX_SCHEMA_VERSION = "pqenv-inbox-2"
_META_TABLE = "pqenv_queue_schema_meta"

_OUTBOX_COLUMNS: frozenset[str] = frozenset(
    {
        "msg_id",
        "suite_id",
        "envelope_bytes",
        "envelope_sha3",
        "version",
        "status",
        "reissue_count",
        "note",
        "updated_at",
    }
)
_INBOX_COLUMNS: frozenset[str] = frozenset(
    {"envelope_sha3", "header_hash", "suite_id", "msg_id_label", "admitted_at"}
)

_OUTBOX_CREATE_SQL = """
CREATE TABLE IF NOT EXISTS outbox (
    msg_id TEXT PRIMARY KEY,
    suite_id INTEGER NOT NULL,
    envelope_bytes BLOB NOT NULL,
    envelope_sha3 TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    reissue_count INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
)
"""

_INBOX_CREATE_SQL = """
CREATE TABLE IF NOT EXISTS inbox_seen_hashes (
    envelope_sha3 TEXT PRIMARY KEY,
    header_hash TEXT NOT NULL,
    suite_id INTEGER NOT NULL,
    msg_id_label TEXT,
    admitted_at TEXT NOT NULL
)
"""


class QueueRetryableError(AdmissionError):
    """Transient queue/storage failure (SQLite lock/busy, I/O); safe to retry with backoff.

    Subclasses the existing `AdmissionError` (errors.py is not modified); consumers
    must catch this BEFORE `AdmissionError` because replay-dedup `AdmissionError`
    is permanent while this one is retryable.
    """


class ReplayAdmissionError(AdmissionError):
    """Exact-redelivery replay dedup: this envelope digest was already admitted.

    Typed subclass so the endpoint can distinguish exact-replay dedup (the ONLY
    `AdmissionError` class allowed to take the DUPLICATE_SAFE/auto-confirm path)
    from other admission rejections such as header-hash conflicts, which must
    never be misclassified as dedup and never mark an outbox row CONFIRMED.
    Subclasses `AdmissionError`, so existing `except AdmissionError` handlers
    keep working; consumers catching dedup specifically must catch this BEFORE
    `AdmissionError`.
    """


class QueueTimeBaseError(AdmissionError):
    """Explicit `now` is not on the queue's single documented time base.

    All queue timestamps are seconds on the `time.monotonic()` scale. An explicit
    `now` that is non-finite, negative, or >= `_QUEUE_TIME_BASE_MAX_S` (wall-clock
    epoch values such as `time.time()` are always >= 1e9 for any date after
    2001-09-09) is rejected with this typed error instead of silently wedging
    leases/defers for decades. This is a caller bug, NOT a retryable failure:
    consumers must not feed it back into the retry/defer paths.
    """


# Upper bound for plausible time.monotonic() readings (~31.7 years of
# continuous uptime). Wall-clock epoch seconds are always >= this bound, so any
# explicit `now` at/above it is wall/monotonic mixing and is rejected.
_QUEUE_TIME_BASE_MAX_S = 1_000_000_000.0


def _queue_now(now: float | None) -> float:
    """Enforce the single queue time base.

    `now=None` reads `time.monotonic()`; an explicit `now` must be a finite,
    non-negative monotonic-scale timestamp below `_QUEUE_TIME_BASE_MAX_S`.
    Wall-clock values (`time.time()`) are rejected with `QueueTimeBaseError`
    so mixed time bases can never wedge leases/defers (an item could otherwise
    stay invisible for ~55 years) — they fail fast and typed at the API boundary
    instead.
    """
    if now is None:
        return time.monotonic()
    ts = float(now)
    if not math.isfinite(ts) or ts < 0.0 or ts >= _QUEUE_TIME_BASE_MAX_S:
        raise QueueTimeBaseError(
            f"now={now!r} is not on the queue time base (seconds on the "
            f"time.monotonic() scale, 0 <= now < {_QUEUE_TIME_BASE_MAX_S:g}); "
            "wall-clock epoch values (time.time()) and non-finite/negative "
            "values are rejected to prevent lease/defer wedges — pass "
            "monotonic-scale timestamps or omit now"
        )
    return ts


def _queue_duration(value: float, *, name: str, max_s: float) -> float:
    """Validate a queue duration (lease/backoff) on the queue time base.

    Non-finite, negative, or larger-than-`max_s` values are rejected with the
    typed QueueTimeBaseError (caller bug, not retryable): an infinite lease
    disables lease reclaim (a wedged in-flight item) and a NaN backoff makes an item invisible
    forever.
    """
    ts = float(value)
    if not math.isfinite(ts) or ts < 0.0 or ts > max_s:
        raise QueueTimeBaseError(
            f"{name}={value!r} must be a finite duration with 0 <= {name} <= {max_s:g} s"
        )
    return ts


def _bounded_append(items: list[Any], item: Any, limit: int) -> None:
    """Append and keep only the newest `limit` entries (bounded history)."""
    items.append(item)
    excess = len(items) - limit
    if excess > 0:
        del items[:excess]


@runtime_checkable
class EnvelopeAdmitter(Protocol):
    """Structural interface decoupled from concrete admission/audit implementations.

    Contract relied on by `QueueEndpoint`:
    - `ReplayAdmissionError` means "this exact envelope digest is already
      admitted" and is the ONLY error that may take the dedup/auto-confirm path.
    - `QueueRetryableError` should mean "nothing was committed". The endpoint does
      not trust that blindly: when the admitter also offers the OPTIONAL
      method `contains_digest(envelope_sha3: str) -> bool` (as
      `SqliteInboxAdmitter` does), the endpoint asks it before a transient
      failure may exhaust into the DLQ. Admitters without it are taken at
      their word.
    """

    def admit(
        self,
        envelope_bytes: bytes,
        *,
        msg_id: str | None = None,
    ) -> tuple[bytes, EnvelopeInfo]:
        """Verify, authenticate, deduplicate, and decrypt one envelope."""
        ...


@dataclass(frozen=True, slots=True)
class DeliveryToken:
    """Per-message lease token issued by UntrustedQueueBroker (no cumulative offset).

    `delivery_attempt` counts every poll of the item. `retained_polls`
    counts the earlier polls that ended in a retention defer (PENDING
    window, UNRESOLVED retention, post-commit transient) rather than a real
    delivery failure; the endpoint's attempt budget uses the difference.
    """

    token_id: str
    msg_id: str
    delivery_attempt: int
    enqueued_seq: int
    retained_polls: int = 0


@dataclass(frozen=True, slots=True)
class DeadLetterEntry:
    """One permanently-failed frame held in the broker's bounded dead-letter queue."""

    msg_id: str
    raw_bytes: bytes
    reason: str
    delivery_attempt: int
    dead_lettered_at: float


@dataclass(slots=True)
class _QueuedItem:
    msg_id: str
    raw_bytes: bytes
    priority: int
    enqueued_seq: int
    order_index: int
    visible_at: float
    attempts: int = 0
    in_flight_token: str | None = None
    lease_expires_at: float | None = None
    retained_polls: int = 0


class UntrustedQueueBroker:
    """In-memory priority/FIFO broker with individual token ack/defer and adversarial hooks.

    Security model: Treated as completely untrusted. It may duplicate, reorder,
    corrupt bytes, or inject arbitrary garbage frames. Delivery uses per-message
    `DeliveryToken` leases — acknowledging message N never advances an offset over
    messages < N. In-flight items carry a bounded lease: expired leases are
    reclaimed by `poll` and late tokens are rejected by `ack`/`defer`/`dead_letter`.
    Broker depth and DLQ depth are bounded.

    Time base: ALL timestamps are seconds on the time.monotonic()
    scale. `now=None` reads time.monotonic(); an explicit `now` must be a finite,
    non-negative monotonic-scale value below 1e9 s — wall-clock epoch values
    (time.time()) are rejected with QueueTimeBaseError so mixed time bases can
    never wedge leases/defers. msg_id is canonicalized/bounded at enqueue:
    1-128 chars, no C0/C1 controls, bidi, ZWSP, or line separators.

    Further hardening:
    - One time source per broker: the first time-taking call latches
      either "explicit" (`now` passed) or "clock" (`now=None`, read from
      time.monotonic() at call time); a later call using the other source
      raises QueueTimeBaseError. Mixing a small synthetic `now` with the real
      monotonic clock otherwise reclaims live leases (double delivery).
    - `lease_s` (constructor and per-poll) must satisfy 0 <= lease_s <=
      MAX_LEASE_SECONDS and `defer(backoff_s)` must be finite and <=
      MAX_DEFER_SECONDS. `lease_s=0` stays accepted (degenerate: every
      token is late) because existing regressions rely on it.
    - All public methods are serialized by a re-entrant lock.
    - The token histories keep only the newest `history_limit` entries.
    - `defer(..., count_attempt=False)` records a retention poll that does not
      consume the delivery-attempt budget.
    """

    def __init__(
        self,
        *,
        max_depth: int = DEFAULT_MAX_BROKER_DEPTH,
        max_dlq_depth: int = DEFAULT_MAX_DLQ_DEPTH,
        lease_s: float = DEFAULT_LEASE_SECONDS,
        history_limit: int = DEFAULT_HISTORY_LIMIT,
    ) -> None:
        self._lock = threading.RLock()
        self._items: list[_QueuedItem] = []
        self._next_seq: int = 1
        self._seen_payloads: dict[str, bytes] = {}
        self._seen_priorities: dict[str, int] = {}
        self._max_depth = max(1, int(max_depth))
        self._max_dlq_depth = max(0, int(max_dlq_depth))
        self._lease_s = _queue_duration(lease_s, name="lease_s", max_s=MAX_LEASE_SECONDS)
        self._history_limit = max(1, int(history_limit))
        self._time_mode: str | None = None
        self.acked_tokens: list[DeliveryToken] = []
        self.deferred_tokens: list[DeliveryToken] = []
        self.dead_lettered_tokens: list[DeliveryToken] = []
        self.dead_letters: list[DeadLetterEntry] = []
        self.dlq_dropped: int = 0

    @property
    def max_depth(self) -> int:
        return self._max_depth

    def remaining_capacity(self) -> int:
        """Free broker slots before the depth quota applies backpressure."""
        with self._lock:
            return max(0, self._max_depth - len(self._items))

    def _ts(self, now: float | None) -> float:
        """Validate `now` and enforce one time source per broker."""
        ts = _queue_now(now)
        mode = "clock" if now is None else "explicit"
        if self._time_mode is None:
            self._time_mode = mode
        elif self._time_mode != mode:
            raise QueueTimeBaseError(
                f"this broker already uses the {self._time_mode!r} time source; mixing "
                "explicit `now` values with the default time.monotonic() clock on one "
                "broker reclaims live leases (double delivery) — use one source per broker"
            )
        return ts

    def enqueue(self, msg_id: str, raw_bytes: bytes, *, priority: int = 0) -> int:
        with self._lock:
            return self._enqueue_locked(msg_id, raw_bytes, priority=priority)

    def _enqueue_locked(self, msg_id: str, raw_bytes: bytes, *, priority: int) -> int:
        # Canonicalize/bound the untrusted msg_id at the broker
        # boundary (1-128 chars, no C0/C1 controls, bidi, ZWSP, separators).
        msg_id = _canonical_msg_id(msg_id)
        if len(self._items) >= self._max_depth:
            raise AdmissionError(
                f"Broker depth quota exceeded ({self._max_depth} items); "
                "backpressure applied — retry later"
            )
        seq = self._next_seq
        self._next_seq += 1
        payload = bytes(raw_bytes)
        self._seen_payloads[msg_id] = payload
        self._seen_priorities[msg_id] = priority
        # Bound the adversarial-history maps as well (memory hygiene).
        cap = max(64, 4 * self._max_depth)
        while len(self._seen_payloads) > cap:
            oldest = next(iter(self._seen_payloads))
            del self._seen_payloads[oldest]
            self._seen_priorities.pop(oldest, None)
        self._items.append(
            _QueuedItem(
                msg_id=msg_id,
                raw_bytes=payload,
                priority=priority,
                enqueued_seq=seq,
                order_index=seq,
                visible_at=0.0,
            )
        )
        return seq

    def poll(
        self,
        *,
        now: float | None = None,
        lease_s: float | None = None,
    ) -> tuple[DeliveryToken, bytes] | None:
        with self._lock:
            lease = (
                self._lease_s
                if lease_s is None
                else _queue_duration(lease_s, name="lease_s", max_s=MAX_LEASE_SECONDS)
            )
            ts = self._ts(now)
            return self._poll_locked(ts, lease)

    def _poll_locked(self, ts: float, lease: float) -> tuple[DeliveryToken, bytes] | None:
        candidates: list[_QueuedItem] = []
        for item in self._items:
            if item.in_flight_token is None:
                if item.visible_at <= ts:
                    candidates.append(item)
            elif item.lease_expires_at is not None and item.lease_expires_at <= ts:
                # Expired in-flight lease: reclaim the item for redelivery.
                item.in_flight_token = None
                item.lease_expires_at = None
                item.visible_at = ts
                candidates.append(item)
        if not candidates:
            return None
        candidates.sort(key=lambda it: (-it.priority, it.order_index))
        chosen = candidates[0]
        chosen.attempts += 1
        token_id = uuid.uuid4().hex
        chosen.in_flight_token = token_id
        chosen.lease_expires_at = ts + lease
        token = DeliveryToken(
            token_id=token_id,
            msg_id=chosen.msg_id,
            delivery_attempt=chosen.attempts,
            enqueued_seq=chosen.enqueued_seq,
            retained_polls=chosen.retained_polls,
        )
        return token, chosen.raw_bytes

    def _live_item(self, token: DeliveryToken, ts: float) -> int | None:
        """Index of the item still leased to `token`, or None (late-token rule).

        A token whose lease has expired is rejected, and its item is released back
        to the visible pool at `ts` (it stays deliverable).
        """
        for idx, item in enumerate(self._items):
            if item.msg_id == token.msg_id and item.in_flight_token == token.token_id:
                if item.lease_expires_at is not None and item.lease_expires_at <= ts:
                    item.in_flight_token = None
                    item.lease_expires_at = None
                    item.visible_at = ts
                    return None
                return idx
        return None

    def ack(self, token: DeliveryToken, *, now: float | None = None) -> bool:
        """Acknowledge ONLY the specific message bound to `token` (never cumulative).

        Late tokens (lease already expired) are rejected and the item is released
        back to the visible pool (late-token rejection).
        """
        with self._lock:
            ts = self._ts(now)
            idx = self._live_item(token, ts)
            if idx is None:
                return False
            del self._items[idx]
            _bounded_append(self.acked_tokens, token, self._history_limit)
            return True

    def defer(
        self,
        token: DeliveryToken,
        backoff_s: float = 0.0,
        *,
        now: float | None = None,
        count_attempt: bool = True,
    ) -> bool:
        """Release ONLY the specific message bound to `token` back to pending with backoff.

        Late tokens (lease already expired) are rejected and the item is released
        immediately (late-token rejection). `backoff_s` must be finite and
        <= MAX_DEFER_SECONDS (negative values are clamped to 0, as before).
        `count_attempt=False` marks this poll as a retention poll.
        """
        with self._lock:
            backoff = float(backoff_s)
            if not math.isnan(backoff) and backoff < 0.0:
                backoff = 0.0
            backoff = _queue_duration(backoff, name="backoff_s", max_s=MAX_DEFER_SECONDS)
            ts = self._ts(now)
            idx = self._live_item(token, ts)
            if idx is None:
                return False
            item = self._items[idx]
            item.in_flight_token = None
            item.lease_expires_at = None
            item.visible_at = ts + backoff
            if not count_attempt:
                item.retained_polls += 1
            _bounded_append(self.deferred_tokens, token, self._history_limit)
            return True

    def dead_letter(self, token: DeliveryToken, *, reason: str, now: float | None = None) -> bool:
        """Move the token's message to the bounded dead-letter queue (permanent failures).

        Returns True if the entry was stored; False if the token was stale/late (the
        item stays deliverable) or the DLQ bound was reached (the item is removed
        and the drop is counted in `dlq_dropped` — a documented residual).
        """
        with self._lock:
            ts = self._ts(now)
            idx = self._live_item(token, ts)
            if idx is None:
                return False
            item = self._items.pop(idx)
            _bounded_append(self.dead_lettered_tokens, token, self._history_limit)
            if len(self.dead_letters) >= self._max_dlq_depth:
                self.dlq_dropped += 1
                return False
            self.dead_letters.append(
                DeadLetterEntry(
                    msg_id=item.msg_id,
                    raw_bytes=item.raw_bytes,
                    reason=reason,
                    delivery_attempt=token.delivery_attempt,
                    dead_lettered_at=ts,
                )
            )
            return True

    def pending_count(self) -> int:
        with self._lock:
            return sum(1 for item in self._items if item.in_flight_token is None)

    def in_flight_count(self) -> int:
        with self._lock:
            return sum(1 for item in self._items if item.in_flight_token is not None)

    def total_count(self) -> int:
        with self._lock:
            return len(self._items)

    def dlq_count(self) -> int:
        with self._lock:
            return len(self.dead_letters)

    def list_msg_ids(self) -> list[str]:
        with self._lock:
            return [item.msg_id for item in self._items]

    # --- Adversarial Fault-Injection Hooks ---

    def inject_duplicate(self, msg_id: str) -> bool:
        """Re-enqueue a duplicate copy of a previously seen or currently queued message."""
        with self._lock:
            raw: bytes | None = None
            prio = 0
            for item in self._items:
                if item.msg_id == msg_id:
                    raw = item.raw_bytes
                    prio = item.priority
                    break
            if raw is None:
                raw = self._seen_payloads.get(msg_id)
                prio = self._seen_priorities.get(msg_id, 0)
            if raw is None:
                return False
            self._enqueue_locked(msg_id, raw, priority=prio)
            return True

    def inject_tamper_byte(
        self,
        offset: int,
        *,
        msg_id: str | None = None,
        xor_mask: int = 0x01,
    ) -> bool:
        """Flip byte bits at `offset` in a pending queued message to simulate tampering."""
        if offset < 0:
            return False
        with self._lock:
            for item in self._items:
                if item.in_flight_token is not None:
                    continue
                if msg_id is not None and item.msg_id != msg_id:
                    continue
                if offset >= len(item.raw_bytes):
                    return False
                buf = bytearray(item.raw_bytes)
                buf[offset] ^= xor_mask & 0xFF
                item.raw_bytes = bytes(buf)
                return True
            return False

    def reorder_pending(self) -> int:
        """Reverse delivery order of currently pending items to simulate broker reordering."""
        with self._lock:
            pending = [it for it in self._items if it.in_flight_token is None]
            if len(pending) < 2:
                return len(pending)
            pending.sort(key=lambda it: it.order_index)
            reversed_indices = [it.order_index for it in reversed(pending)]
            for it, new_idx in zip(pending, reversed_indices, strict=True):
                it.order_index = new_idx
            return len(pending)

    def inject_garbage(self, raw_bytes: bytes, *, msg_id: str | None = None, priority: int = 0) -> str:
        """Inject arbitrary malformed bytes into the broker queue."""
        gid = msg_id or f"garbage-{uuid.uuid4().hex[:8]}"
        self.enqueue(gid, raw_bytes, priority=priority)
        return gid


@dataclass(frozen=True, slots=True)
class OutboxRecord:
    """Durable outbox row persisted in SQLite.

    `envelope_sha3` is the authenticated identity of the current envelope and
    `version` is the reissue fence (incremented on every `authorize_reissue`;
    mirrors `reissue_count`, which is kept for API compatibility). Both fields
    were appended with defaults so legacy positional construction still works.
    """

    msg_id: str
    suite_id: int
    envelope_bytes: bytes
    status: str
    reissue_count: int
    note: str
    updated_at: str
    envelope_sha3: str = ""
    version: int = 0


@contextmanager
def _begin_immediate(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """BEGIN IMMEDIATE ... COMMIT, rolling back on any failure INCLUDING a failed COMMIT.

    SQLite keeps the transaction open when COMMIT fails (SQLITE_BUSY,
    deferred-constraint violation). Without a rollback the connection is stuck
    ("cannot start a transaction within a transaction") and every later call
    fails. After a failed COMMIT the write did NOT land; the original sqlite3
    error is re-raised for `_sql_errors_typed` to map. If the rollback itself
    fails, the connection state is unknown and a typed QueueRetryableError is
    raised (callers must not assume the write is absent in that case).
    """
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException as exc:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error as rb_exc:
            # Rollback failure: connection state unknown — surface a typed
            # retryable error instead of leaving a stuck transaction.
            raise QueueRetryableError(
                f"SQLite rollback failed after {exc!r}: {rb_exc}"
            ) from exc
        raise
    try:
        conn.execute("COMMIT")
    except sqlite3.Error as commit_exc:
        if conn.in_transaction:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error as rb_exc:
                raise QueueRetryableError(
                    f"SQLite COMMIT failed ({commit_exc}) and ROLLBACK failed ({rb_exc}); "
                    "connection state unknown"
                ) from commit_exc
        raise


@contextmanager
def _sql_errors_typed() -> Iterator[None]:
    """Map raw sqlite3 exceptions to typed pqenv errors at the store boundary."""
    try:
        yield
    except PQEnvError:
        raise
    except sqlite3.IntegrityError as exc:
        raise AdmissionError(f"SQLite integrity violation: {exc}") from exc
    except sqlite3.OperationalError as exc:
        raise QueueRetryableError(f"Transient SQLite failure (retryable): {exc}") from exc
    except sqlite3.DatabaseError as exc:
        raise AdmissionError(f"SQLite database error: {exc}") from exc


def _configure_wal_connection(db_path: str | Path) -> sqlite3.Connection:
    """Open an autocommit connection in WAL mode, or fail closed.

    `check_same_thread=False` is kept so a connection may be used from several
    threads, but every owner (`OutboxPublisher`, `SqliteInboxAdmitter`) serializes
    all use of its connection with a re-entrant lock.
    """
    conn = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
    try:
        row = conn.execute("PRAGMA journal_mode=WAL").fetchone()
        mode = str(row[0]).lower() if row is not None else ""
        if mode != "wal":
            raise AdmissionError(
                f"SQLite refused WAL journal mode for {str(db_path)!r} (got {mode!r}); "
                "the queue's durability assumptions need WAL — refusing to continue"
            )
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA busy_timeout=5000")
    except BaseException:
        conn.close()
        raise
    return conn


def _ensure_schema(
    conn: sqlite3.Connection,
    *,
    table: str,
    version_key: str,
    expected_version: str,
    create_sql: str,
    required_columns: frozenset[str],
) -> None:
    """Create the hardened schema, or REJECT a legacy DB (never silently migrate)."""
    tables = {
        str(row[0])
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    if table in tables:
        stored_version: str | None = None
        if _META_TABLE in tables:
            row = conn.execute(
                f"SELECT value FROM {_META_TABLE} WHERE key = ?", (version_key,)
            ).fetchone()
            if row is not None:
                stored_version = str(row[0])
        columns = {
            str(row[1]) for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        if stored_version != expected_version or not required_columns.issubset(columns):
            raise AdmissionError(
                f"Legacy or unsupported {table!r} schema in this database "
                f"(expected schema {expected_version!r}); refusing silent migration "
                "to an insecure layout — create a fresh synthetic DB."
            )
        return
    conn.execute(create_sql)
    conn.execute(
        f"CREATE TABLE IF NOT EXISTS {_META_TABLE} "
        "(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )
    conn.execute(
        f"INSERT OR REPLACE INTO {_META_TABLE} (key, value) VALUES (?, ?)",
        (version_key, expected_version),
    )


def _is_forbidden_msg_id_char(ch: str) -> bool:
    """True for characters never allowed in a queue msg_id.

    Covers C0 controls + DEL, C1 controls (U+0080–U+009F), bidi controls
    (U+202A–U+202E, U+2066–U+2069), zero-width/format chars (U+200B–U+200D,
    U+FEFF) and line/paragraph separators (U+2028/U+2029) — spoofing
    classes that survived the old sanitizer.
    """
    o = ord(ch)
    if o < 32 or o == 127:  # C0 controls + DEL
        return True
    if 0x80 <= o <= 0x9F:  # C1 controls
        return True
    if 0x202A <= o <= 0x202E or 0x2066 <= o <= 0x2069:  # bidi controls
        return True
    if o in (0x200B, 0x200C, 0x200D, 0xFEFF):  # zero-width space/joiners/BOM
        return True
    return o in (0x2028, 0x2029)  # line/paragraph separators


def _canonical_msg_id(msg_id: str) -> str:
    """Canonicalize/bound an untrusted queue msg_id at the enqueue boundary.

    Returns the canonical form (surrounding whitespace stripped). Raises a typed
    `AdmissionError` for non-str, empty, overlong (>128) or control/bidi/
    zero-width/separator-containing ids — instead of letting raw labels flow
    into outcomes, reports, or the outbox PRIMARY KEY. Applied identically at
    `UntrustedQueueBroker.enqueue` and `OutboxPublisher.enqueue_envelope` so the
    broker label and the outbox row key always agree.
    """
    if not isinstance(msg_id, str):
        raise AdmissionError(f"msg_id must be str, got {type(msg_id).__name__}")
    cleaned = msg_id.strip()
    if not cleaned:
        raise AdmissionError("msg_id must be non-empty after stripping whitespace")
    if len(cleaned) > MAX_MSG_LABEL_LEN:
        raise AdmissionError(
            f"msg_id exceeds the {MAX_MSG_LABEL_LEN}-char bound ({len(cleaned)} chars)"
        )
    bad = sorted({hex(ord(ch)) for ch in cleaned if _is_forbidden_msg_id_char(ch)})
    if bad:
        raise AdmissionError(
            f"msg_id contains forbidden control/format characters: {bad}"
        )
    return cleaned


def _sanitize_msg_label(msg_id: str | None, *, max_len: int = MAX_MSG_LABEL_LEN) -> str | None:
    """Bound/validate the untrusted broker msg_id before storing it as a display label.

    Strips C0/DEL, C1 controls, bidi controls, zero-width chars and
    line/paragraph separators (previously only ord<32 and ==127 survived as
    C1/bidi/ZWSP/U+2028). The label NEVER influences dedup, admission,
    conflict, or confirmation. Invalid/overlong labels are dropped (None)
    rather than truncated-and-merged.
    """
    if msg_id is None:
        return None
    cleaned = "".join(ch for ch in msg_id.strip() if not _is_forbidden_msg_id_char(ch))
    if not cleaned or len(cleaned) > max_len:
        return None
    return cleaned


def _outcome_msg_label(msg_id: str) -> str:
    """Sanitized display label for DeliveryOutcome/admitted entries.

    Defense-in-depth on top of the enqueue-boundary canonicalization: outcomes
    and reports only ever carry sanitized labels, never raw broker strings.
    """
    return _sanitize_msg_label(msg_id) or ""


class OutboxPublisher:
    """Transactional SQLite WAL outbox with relay/recovery and digest/version fencing.

    PUBLISHED is not a dead state — `publish_pending` enqueues
    outside the DB transaction and marks PUBLISHED with a digest/version precondition,
    and `recover_published` re-enqueues PUBLISHED rows at startup. Reissue is
    fenced to PENDING/UNRESOLVED and increments `version`; confirmation requires
    matching keyword `envelope_sha3`/`version` and normally PUBLISHED status.

    All connection use is serialized by a re-entrant lock; write
    methods return the row as read INSIDE their transaction;
    `enqueue_envelope` validates framing and suite; relays are
    remembered per broker instance so `recover_published` does not amplify
    duplicates. The relay memory is per process and per broker object:
    a real deployment needs a durable `last_relayed_at` column (schema change,
    not made here).
    """

    def __init__(self, db_path: str | Path) -> None:
        self._lock = threading.RLock()
        self._relay_log: weakref.WeakKeyDictionary[
            UntrustedQueueBroker, dict[tuple[str, str], float]
        ] = weakref.WeakKeyDictionary()
        self._conn = _configure_wal_connection(db_path)
        try:
            with _sql_errors_typed():
                with _begin_immediate(self._conn):
                    _ensure_schema(
                        self._conn,
                        table="outbox",
                        version_key="outbox_schema",
                        expected_version=_OUTBOX_SCHEMA_VERSION,
                        create_sql=_OUTBOX_CREATE_SQL,
                        required_columns=_OUTBOX_COLUMNS,
                    )
        except Exception:
            self._conn.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_record(row: Any) -> OutboxRecord:
        return OutboxRecord(
            msg_id=str(row[0]),
            suite_id=int(row[1]),
            envelope_bytes=bytes(row[2]),
            status=str(row[3]),
            reissue_count=int(row[4]),
            note=str(row[5]),
            updated_at=str(row[6]),
            envelope_sha3=str(row[7]),
            version=int(row[8]),
        )

    _RECORD_COLUMNS = (
        "msg_id, suite_id, envelope_bytes, status, reissue_count, "
        "note, updated_at, envelope_sha3, version"
    )

    def _fetch_record(self, msg_id: str) -> OutboxRecord | None:
        """Raw row read on the owned connection (caller holds the lock / tx)."""
        row = self._conn.execute(
            f"SELECT {self._RECORD_COLUMNS} FROM outbox WHERE msg_id = ?", (msg_id,)
        ).fetchone()
        return None if row is None else self._row_to_record(row)

    def _note_relay(self, broker: UntrustedQueueBroker, msg_id: str, sha3: str) -> None:
        log = self._relay_log.setdefault(broker, {})
        key = (msg_id, sha3)
        log.pop(key, None)  # re-insert so dict order stays oldest-first
        log[key] = time.monotonic()
        while len(log) > _RELAY_LOG_CAP:
            del log[next(iter(log))]

    @staticmethod
    def _written(rec: OutboxRecord | None, msg_id: str) -> OutboxRecord:
        if rec is None:  # explicit check: must also hold under `python -O`
            raise AdmissionError(f"outbox row {msg_id!r} vanished inside its own transaction")
        return rec

    def __enter__(self) -> OutboxPublisher:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def enqueue_envelope(
        self,
        msg_id: str,
        suite_id: int,
        envelope_bytes: bytes,
        *,
        status: str = "PENDING",
        note: str = "",
    ) -> OutboxRecord:
        """Insert a new outbox row. Only status='PENDING' is accepted (no workflow bypass).

        The bytes must parse as a PQEV envelope (typed EnvelopeFormatError
        otherwise) whose suite equals `suite_id` (AdmissionError otherwise), the
        same validation `authorize_reissue` applies. Nothing is written on failure.
        """
        if status != "PENDING":
            raise AdmissionError(
                f"enqueue_envelope accepts only status='PENDING' (got {status!r}); "
                "PUBLISHED/CONFIRMED/UNRESOLVED are reachable only via the "
                "relay/confirm/reissue workflows"
            )
        # The outbox msg_id PRIMARY KEY gets the same canonical
        # 1-128/no-controls bound as the broker label, so relay lookups agree.
        msg_id = _canonical_msg_id(msg_id)
        info = inspect_envelope(envelope_bytes)  # typed EnvelopeFormatError
        if int(info.suite.suite_id) != int(suite_id):
            raise AdmissionError(
                f"enqueue_envelope suite mismatch for msg_id {msg_id!r}: envelope "
                f"0x{int(info.suite.suite_id):04x} != declared 0x{int(suite_id):04x}"
            )
        digest = hashlib.sha3_256(envelope_bytes).hexdigest()
        now = datetime.now(UTC).isoformat()
        with self._lock, _sql_errors_typed():
            with _begin_immediate(self._conn):
                self._conn.execute(
                    """
                    INSERT INTO outbox
                        (msg_id, suite_id, envelope_bytes, envelope_sha3, version,
                         status, reissue_count, note, updated_at)
                    VALUES (?, ?, ?, ?, 0, 'PENDING', 0, ?, ?)
                    """,
                    (msg_id, int(suite_id), sqlite3.Binary(envelope_bytes), digest, note, now),
                )
                rec = self._fetch_record(msg_id)
        return self._written(rec, msg_id)

    def publish_pending(
        self,
        broker: UntrustedQueueBroker,
        *,
        priority: int = 0,
    ) -> list[str]:
        """Relay PENDING rows to the broker.

        The row is read first, the broker enqueue happens OUTSIDE any DB transaction,
        and only then is the row marked PUBLISHED — with a digest/version/status
        precondition. A crash between enqueue and mark leaves the row PENDING, so a
        later relay pass re-enqueues (duplicates are safe through inbox dedup); a
        crash after the mark is reconciled by `recover_published`.

        Every successful broker enqueue is remembered for `broker` so a
        following `recover_published` on the same broker does not duplicate it.
        """
        with self._lock, _sql_errors_typed():
            rows = self._conn.execute(
                "SELECT msg_id, envelope_bytes, envelope_sha3, version FROM outbox "
                "WHERE status = 'PENDING' ORDER BY updated_at ASC, rowid ASC"
            ).fetchall()
        published: list[str] = []
        for row in rows:
            mid = str(row[0])
            try:
                broker.enqueue(mid, bytes(row[1]), priority=priority)  # outside any DB tx
            except AdmissionError:
                # Broker depth quota: leave the row PENDING for a later relay pass.
                break
            rowcount = 0
            with self._lock:
                self._note_relay(broker, mid, str(row[2]))
                with _sql_errors_typed():
                    with _begin_immediate(self._conn):
                        cur = self._conn.execute(
                            "UPDATE outbox SET status = 'PUBLISHED', updated_at = ? "
                            "WHERE msg_id = ? AND status = 'PENDING' "
                            "AND envelope_sha3 = ? AND version = ?",
                            (datetime.now(UTC).isoformat(), mid, str(row[2]), int(row[3])),
                        )
                        rowcount = cur.rowcount
            if rowcount == 1:
                published.append(mid)
            # else: the row changed concurrently (reissue/confirm); the enqueued copy
            # is stale and will be rejected by the consumer-side digest fence.
        return published

    def recover_published(
        self,
        broker: UntrustedQueueBroker,
        *,
        priority: int = 0,
        horizon_s: float | None = None,
        reserve_headroom: int | None = None,
        force: bool = False,
    ) -> list[str]:
        """Reconciliation of PUBLISHED rows whose broker copy may be lost.

        Re-enqueues frames whose broker copy may have been lost in a crash. Duplicates
        are safe: inbox dedup keys on the envelope digest and the consumer digest
        fence rejects stale copies. Rows remain PUBLISHED.

        No amplification, no starvation:
        - A row whose current (msg_id, digest) was relayed to THIS broker object by
          this publisher less than `horizon_s` seconds ago (default
          DEFAULT_RECOVER_HORIZON_S, measured on time.monotonic()) is skipped. After a
          real broker loss the operator recovers into the new broker object, which
          has no relay history, so everything is re-enqueued once.
        - Recovery stops while `broker.remaining_capacity() <= reserve_headroom`
          (default: a quarter of the broker depth, at least 1), so recovery can
          never consume the space fresh PENDING rows need.
        - `force=True` skips both guards (explicit operator override).
        """
        horizon = (
            DEFAULT_RECOVER_HORIZON_S
            if horizon_s is None
            else _queue_duration(horizon_s, name="horizon_s", max_s=MAX_DEFER_SECONDS)
        )
        reserve = (
            max(1, broker.max_depth // 4)
            if reserve_headroom is None
            else max(0, int(reserve_headroom))
        )
        with self._lock, _sql_errors_typed():
            rows = self._conn.execute(
                "SELECT msg_id, envelope_bytes, envelope_sha3 FROM outbox "
                "WHERE status = 'PUBLISHED' ORDER BY updated_at ASC, rowid ASC"
            ).fetchall()
        recovered: list[str] = []
        now_mono = time.monotonic()
        for row in rows:
            mid = str(row[0])
            sha3 = str(row[2])
            if not force:
                with self._lock:
                    relayed_at = self._relay_log.get(broker, {}).get((mid, sha3))
                if relayed_at is not None and now_mono - relayed_at < horizon:
                    continue
                if broker.remaining_capacity() <= reserve:
                    break
            try:
                broker.enqueue(mid, bytes(row[1]), priority=priority)
            except AdmissionError:
                # Broker depth quota; remaining rows stay PUBLISHED for the next pass.
                break
            with self._lock:
                self._note_relay(broker, mid, sha3)
            recovered.append(mid)
        return recovered

    def reconcile_relay(
        self,
        broker: UntrustedQueueBroker,
        *,
        priority: int = 0,
    ) -> dict[str, list[str]]:
        """One operator reconciliation pass: relay PENDING + recover PUBLISHED.

        Combines `publish_pending` + `recover_published`; both are idempotent-safe
        (inbox digest dedup + the consumer digest fence make duplicate broker
        copies harmless). Nothing in the library schedules this — operators MUST
        run it at startup and periodically. PENDING-window defers never
        dead-letter while they wait, so a missed pass loses nothing but
        also heals nothing.

        The PENDING relay runs FIRST so fresh rows get broker capacity
        before recovery; rows it just published are in the relay memory, so
        recovery in the same pass does not duplicate them. Repeated passes add no
        copies for rows relayed within the recovery horizon.
        """
        published = self.publish_pending(broker, priority=priority)
        recovered = self.recover_published(broker, priority=priority)
        return {"published": published, "recovered": recovered}

    def mark_unresolved(self, msg_id: str, reason: str = "") -> OutboxRecord:
        """Mark an ambiguous/cutover message UNRESOLVED for operator reconciliation.

        Unknown msg_ids raise typed AdmissionError (never KeyError); CONFIRMED rows
        cannot be retroactively unresolved.

        Not fenced on version/digest (deliberate design choice): a consumer that
        calls this after an admit/reissue race also marks a NEWER reissued
        version UNRESOLVED. That is currently the mechanism that stops the
        reissued envelope from being relayed and admitted automatically (a
        double admit), so it is deliberately left as is.
        """
        now = datetime.now(UTC).isoformat()
        with self._lock, _sql_errors_typed():
            with _begin_immediate(self._conn):
                row = self._conn.execute(
                    "SELECT status FROM outbox WHERE msg_id = ?", (msg_id,)
                ).fetchone()
                if row is None:
                    raise AdmissionError(f"Unknown outbox msg_id: {msg_id!r}")
                if str(row[0]) == "CONFIRMED":
                    raise AdmissionError(
                        f"Cannot mark CONFIRMED msg_id {msg_id!r} as UNRESOLVED"
                    )
                cur = self._conn.execute(
                    "UPDATE outbox SET status = 'UNRESOLVED', note = ?, updated_at = ? "
                    "WHERE msg_id = ? AND status != 'CONFIRMED'",
                    (reason, now, msg_id),
                )
                if cur.rowcount != 1:
                    raise AdmissionError(f"Could not mark msg_id {msg_id!r} UNRESOLVED")
                rec = self._fetch_record(msg_id)
        return self._written(rec, msg_id)

    def authorize_reissue(
        self,
        msg_id: str,
        new_suite_id: int,
        new_envelope_bytes: bytes,
        *,
        reason: str = "authorized-cutover-reissue",
    ) -> OutboxRecord:
        """Authorized reissue from PENDING/UNRESOLVED only.

        Increments the `version` fence and changes the envelope digest; PUBLISHED and
        CONFIRMED rows must be marked UNRESOLVED first. The new envelope is validated
        (framing + suite match) before any write; an identical digest is refused.
        """
        now = datetime.now(UTC).isoformat()
        with self._lock, _sql_errors_typed():
            with _begin_immediate(self._conn):
                row = self._conn.execute(
                    "SELECT status, version, reissue_count, envelope_sha3 "
                    "FROM outbox WHERE msg_id = ?",
                    (msg_id,),
                ).fetchone()
                if row is None:
                    raise AdmissionError(f"Unknown outbox msg_id: {msg_id!r}")
                status = str(row[0])
                version = int(row[1])
                reissue_count = int(row[2])
                cur_sha3 = str(row[3])
                if status not in ("PENDING", "UNRESOLVED"):
                    raise AdmissionError(
                        f"Cannot reissue msg_id {msg_id!r} from status {status!r}; "
                        "only PENDING/UNRESOLVED are reissuable (mark UNRESOLVED first)"
                    )
                info = inspect_envelope(new_envelope_bytes)  # typed EnvelopeFormatError
                if int(info.suite.suite_id) != int(new_suite_id):
                    raise AdmissionError(
                        f"Reissue suite mismatch for msg_id {msg_id!r}: envelope "
                        f"0x{int(info.suite.suite_id):04x} != declared 0x{int(new_suite_id):04x}"
                    )
                new_sha3 = hashlib.sha3_256(new_envelope_bytes).hexdigest()
                if new_sha3 == cur_sha3:
                    raise AdmissionError(
                        f"Reissue for msg_id {msg_id!r} would not change the envelope digest"
                    )
                cur = self._conn.execute(
                    """
                    UPDATE outbox
                    SET suite_id = ?, envelope_bytes = ?, envelope_sha3 = ?,
                        version = ?, reissue_count = ?, status = 'PENDING',
                        note = ?, updated_at = ?
                    WHERE msg_id = ? AND status IN ('PENDING', 'UNRESOLVED')
                      AND version = ? AND envelope_sha3 = ?
                    """,
                    (
                        int(new_suite_id),
                        sqlite3.Binary(new_envelope_bytes),
                        new_sha3,
                        version + 1,
                        reissue_count + 1,
                        reason,
                        now,
                        msg_id,
                        version,
                        cur_sha3,
                    ),
                )
                if cur.rowcount != 1:
                    raise AdmissionError(f"Reissue precondition lost for msg_id {msg_id!r}")
                rec = self._fetch_record(msg_id)
        return self._written(rec, msg_id)

    def mark_confirmed(
        self,
        msg_id: str,
        *,
        envelope_sha3: str,
        version: int,
        note: str = "admitted",
    ) -> OutboxRecord:
        """Confirm delivery with digest+version fencing.

        `envelope_sha3` and `version` are REQUIRED keyword arguments. The row must be
        PUBLISHED with matching digest and version; a same-digest idempotent
        re-confirmation of an already CONFIRMED row is allowed; stale digest, stale
        version, or wrong status always fails closed with AdmissionError. Unknown
        msg_ids raise AdmissionError (never KeyError).

        This is a compare-and-set on the row, not a proof of delivery: any caller
        that knows the current digest/version can confirm (informational).
        """
        now = datetime.now(UTC).isoformat()
        with self._lock, _sql_errors_typed():
            with _begin_immediate(self._conn):
                row = self._conn.execute(
                    "SELECT status, envelope_sha3, version FROM outbox WHERE msg_id = ?",
                    (msg_id,),
                ).fetchone()
                if row is None:
                    raise AdmissionError(f"Unknown outbox msg_id: {msg_id!r}")
                status = str(row[0])
                cur_sha3 = str(row[1])
                cur_version = int(row[2])
                if (
                    status == "CONFIRMED"
                    and cur_sha3 == envelope_sha3
                    and cur_version == int(version)
                ):
                    pass  # idempotent same-digest confirmation
                elif status != "PUBLISHED":
                    raise AdmissionError(
                        f"Cannot confirm msg_id {msg_id!r} from status {status!r} "
                        "(expected PUBLISHED)"
                    )
                elif cur_sha3 != envelope_sha3 or cur_version != int(version):
                    raise AdmissionError(
                        f"Stale confirmation rejected for msg_id {msg_id!r}: envelope "
                        "digest/version does not match the current row (fail-closed)"
                    )
                else:
                    cur = self._conn.execute(
                        "UPDATE outbox SET status = 'CONFIRMED', note = ?, updated_at = ? "
                        "WHERE msg_id = ? AND status = 'PUBLISHED' "
                        "AND envelope_sha3 = ? AND version = ?",
                        (note, now, msg_id, envelope_sha3, int(version)),
                    )
                    if cur.rowcount != 1:
                        raise AdmissionError(
                            f"Confirmation precondition lost for msg_id {msg_id!r}"
                        )
                rec = self._fetch_record(msg_id)
        return self._written(rec, msg_id)

    def get_record(self, msg_id: str) -> OutboxRecord | None:
        with self._lock, _sql_errors_typed():
            return self._fetch_record(msg_id)

    def list_records(self, status: str | None = None) -> list[OutboxRecord]:
        with self._lock, _sql_errors_typed():
            if status is not None:
                rows = self._conn.execute(
                    f"SELECT {self._RECORD_COLUMNS} FROM outbox "
                    "WHERE status = ? ORDER BY updated_at ASC, rowid ASC",
                    (status,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    f"SELECT {self._RECORD_COLUMNS} FROM outbox "
                    "ORDER BY updated_at ASC, rowid ASC"
                ).fetchall()
        return [self._row_to_record(r) for r in rows]


class SqliteInboxAdmitter:
    """Self-contained transactional SQLite WAL inbox implementing `EnvelopeAdmitter`.

    Hardening: an explicit `PeerPolicy` is REQUIRED (`policy=None` raises
    PolicyViolationError) and is always passed to `open_envelope`. Dedup identity is
    the FULL envelope SHA3-256 plus a header-hash conflict check — the broker
    `msg_id` is stored only as a bounded, sanitized display label.
    """

    def __init__(
        self,
        db_path: str | Path,
        *,
        recipient: EncryptionKeyPair,
        sender: SigningPublicKey,
        policy: PeerPolicy | None = None,
        expected_context: bytes | str | None = None,
    ) -> None:
        if policy is None:
            raise PolicyViolationError(
                "SqliteInboxAdmitter requires an explicit PeerPolicy; policy=None is "
                "refused (fail-closed). Pass "
                "PeerPolicy.default(policy_id=...) for ordinary local use."
            )
        self._lock = threading.RLock()
        self._conn = _configure_wal_connection(db_path)
        self._recipient = recipient
        self._sender = sender
        self._policy: PeerPolicy = policy
        self.expected_context = expected_context
        try:
            with _sql_errors_typed():
                with _begin_immediate(self._conn):
                    _ensure_schema(
                        self._conn,
                        table="inbox_seen_hashes",
                        version_key="inbox_schema",
                        expected_version=_INBOX_SCHEMA_VERSION,
                        create_sql=_INBOX_CREATE_SQL,
                        required_columns=_INBOX_COLUMNS,
                    )
        except Exception:
            self._conn.close()
            raise

    @property
    def policy(self) -> PeerPolicy:
        return self._policy

    @policy.setter
    def policy(self, value: PeerPolicy | None) -> None:
        if value is None:
            raise PolicyViolationError(
                "policy=None is refused (fail-closed)"
            )
        self._policy = value

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SqliteInboxAdmitter:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def contains_digest(self, envelope_sha3: str) -> bool:
        """True if an envelope with this SHA3-256 hex digest was already admitted.

        Optional capability used by `QueueEndpoint` (see `EnvelopeAdmitter`). Raises
        the typed QueueRetryableError on a transient storage failure.
        """
        with self._lock, _sql_errors_typed():
            row = self._conn.execute(
                "SELECT 1 FROM inbox_seen_hashes WHERE envelope_sha3 = ?",
                (str(envelope_sha3),),
            ).fetchone()
        return row is not None

    def admit(
        self,
        envelope_bytes: bytes,
        *,
        msg_id: str | None = None,
    ) -> tuple[bytes, EnvelopeInfo]:
        """Open + dedup one envelope.

        Dedup keys ONLY on the full envelope SHA3-256 (exact redelivery = duplicate)
        plus a header-hash conflict check; `msg_id` is an untrusted display label and
        never a dedup key. A re-seal of the same plaintext yields a new
        digest and is admitted as a new message (PQEV1 is ciphertext-scoped).

        The digest is looked up BEFORE `open_envelope`. Byte-identical
        redelivery of an envelope that was authenticated and admitted earlier is a
        typed `ReplayAdmissionError` regardless of the CURRENT policy or keys
        (suite retired, recipient key rotated) and costs no KEM/signature work.
        SHA3-256 over the full bytes binds the lookup to the admitted envelope.
        The re-check inside the write transaction stays authoritative for races.

        All use of the connection is serialized by a re-entrant lock, so a
        QueueRetryableError from this method means nothing was committed (BEGIN or
        statement failure rolls back; a failed COMMIT is rolled back by
        `_begin_immediate`). The single exception is a COMMIT failure followed by
        a ROLLBACK failure, reported as "connection state unknown".
        """
        env_digest = hashlib.sha3_256(envelope_bytes).hexdigest()
        if self.contains_digest(env_digest):
            raise ReplayAdmissionError(
                f"Replay detected: envelope SHA3-256 {env_digest} already admitted"
            )
        plaintext, info = open_envelope(
            envelope_bytes,
            recipient=self._recipient,
            sender=self._sender,
            expected_context=self.expected_context,
            policy=self._policy,
        )
        hdr_hex = info.header_hash.hex()
        label = _sanitize_msg_label(msg_id)
        now = datetime.now(UTC).isoformat()
        with self._lock, _sql_errors_typed():
            with _begin_immediate(self._conn):
                dup = self._conn.execute(
                    "SELECT 1 FROM inbox_seen_hashes WHERE envelope_sha3 = ?",
                    (env_digest,),
                ).fetchone()
                if dup is not None:
                    # Typed exact-replay dedup: only this error class
                    # may take the endpoint's DUPLICATE_SAFE/auto-confirm path.
                    raise ReplayAdmissionError(
                        f"Replay detected: envelope SHA3-256 {env_digest} already admitted"
                    )
                conflict = self._conn.execute(
                    "SELECT envelope_sha3 FROM inbox_seen_hashes WHERE header_hash = ?",
                    (hdr_hex,),
                ).fetchone()
                if conflict is not None and str(conflict[0]) != env_digest:
                    raise AdmissionError(
                        "Header-hash conflict: same authenticated header with different "
                        "envelope bytes"
                    )
                self._conn.execute(
                    "INSERT INTO inbox_seen_hashes "
                    "(envelope_sha3, header_hash, suite_id, msg_id_label, admitted_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (env_digest, hdr_hex, int(info.suite.suite_id), label, now),
                )
        return plaintext, info


@dataclass(frozen=True, slots=True)
class DeliveryOutcome:
    """Outcome of polling and admitting one queued broker item.

    What each status does and does NOT guarantee (the delivery-policy
    choices are deliberate design decisions):
    - ADMITTED: this delivery opened the envelope and the inbox committed its
      digest; `plaintext` is set (and also appended to `QueueEndpoint.admitted`).
      If an outbox is attached the row was confirmed before this returned.
      `error` is set only when the broker ack came back late (copy redelivered,
      it then dedups). This is the ONLY status that carries plaintext.
    - ADMITTED_UNRESOLVED: the inbox holds the digest but the outbox confirm did
      not happen (concurrent reissue, or a transient error). `plaintext` is
      None even when this delivery decrypted it; callers that need the payload
      must take it from `QueueEndpoint.admitted` (if this delivery admitted it).
    - DUPLICATE_SAFE: exact redelivery of an admitted envelope; the outbox row
      (if any) is CONFIRMED. No plaintext: the payload was delivered earlier.
      CONFIRMED means "the recipient inbox recorded the digest", not "the
      application applied it" (application effect is at-most-once).
    - DUPLICATE_UNRESOLVED: exact redelivery, but the row is UNRESOLVED or
      moved on, or the confirm failed transiently. No plaintext, no confirm.
    - REJECTED_*: permanent classification. The frame was dead-lettered unless
      `error` says it was acked instead (exact replay without an outbox; stale
      copy whose bytes are already in the inbox), dropped (DLQ full), or still
      deliverable (late token). The outbox row is NOT changed: a permanent
      failure of the outbox's own bytes leaves it PUBLISHED.
    - DEFERRED: retried later with backoff; DLQ_EXHAUSTED: retries (or the
      UNRESOLVED retention bound) used up and the frame dead-lettered.
    """

    msg_id: str
    status: str  # EMPTY | ADMITTED | ADMITTED_UNRESOLVED | DUPLICATE_SAFE | DUPLICATE_UNRESOLVED | REJECTED_REPLAY | REJECTED_ADMISSION | REJECTED_UNKNOWN | REJECTED_STALE | REJECTED_FORMAT | REJECTED_CRYPTO | DEFERRED | DLQ_EXHAUSTED
    suite_id: int | None = None
    plaintext: bytes | None = None
    error: str | None = None
    delivery_attempt: int = 0
    envelope_sha3: str | None = None


class QueueEndpoint:
    """Inbox consumer driving `EnvelopeAdmitter` against an `UntrustedQueueBroker`.

    With an optional `OutboxPublisher` attached, every frame's raw envelope digest
    must match the CURRENT outbox row before admission/confirmation (digest/version fence);
    ADMITTED frames and safe duplicate redeliveries auto-confirm the row. Unknown,
    relabelled, or stale frames are rejected without KeyError, false admission, or
    false confirmation. Without an outbox, secure inbox dedup is preserved and the
    broker `msg_id` is treated only as an untrusted label.

    Rejection policy: transient failures (policy/key/SQLite/ unexpected
    exceptions) are deferred with exponential backoff up to a bounded attempt count,
    then dead-lettered; permanent failures (malformed/tamper) are dead-lettered
    immediately. The consumer edge catches `Exception` (never `BaseException`).

    Admit-vs-reissue: after a successful inbox admit the outbox row is
    RE-READ before confirming; if it changed concurrently (operator reissue),
    the already-admitted frame is never dead-lettered and never false-confirmed —
    the row is marked UNRESOLVED (blocking automatic re-relay/double-admit), the
    processed broker copy is acked, and an honest ADMITTED_UNRESOLVED /
    DUPLICATE_UNRESOLVED outcome is returned for operator reconciliation.
    The race is reported, not prevented: the superseded payload IS admitted.
    Transient post-commit failures: confirm/re-read retries
    after admission (both the post-admit and the typed-replay paths) and fence
    reads on redelivery retain the frame via `_defer_without_dlq` — never DLQ,
    row left PUBLISHED so exact redelivery confirms on recovery, honest outcome
    appended to `deferred` (never `rejected`).
    Only the typed ReplayAdmissionError may take the dedup/auto-confirm
    path; any other AdmissionError is REJECTED_ADMISSION, never confirmed.

    Further hardening:
    - UNRESOLVED-row fence: a copy whose bytes are already in the inbox
      is acked as DUPLICATE_UNRESOLVED (never confirmed); bytes that match
      neither the row nor the inbox are REJECTED_STALE; anything the endpoint
      cannot classify (current-digest copy, or an admitter without
      `contains_digest`) is retained for at most `max_retention_attempts` polls
      (default 4 x max_delivery_attempts), then dead-lettered as
      "retention-exhausted" (the outbox row still holds its bytes).
    - Digest-mismatch fence: a stale copy whose bytes are already
      in the inbox is acked instead of dead-lettered (status stays
      REJECTED_STALE).
    - QueueRetryableError from admit() is checked against the inbox when
      the admitter offers `contains_digest`; a landed write is retained without
      DLQ (ADMITTED_UNRESOLVED) so the redelivery confirms via replay dedup.
    - Without an outbox an exact replay is acked, not dead-lettered.
    - Every dead-letter/defer/ack result is reported honestly in the outcome
      error (late token, DLQ full) instead of being ignored.
    - Retention polls do not consume the attempt budget; the backoff
      exponent is clamped; outcome histories are bounded by
      `history_limit`. `admitted` is NOT bounded: it is the only place the
      plaintext of an ADMITTED frame is kept (deliberate design choice).
    - With `now=None` every broker call reads the broker's clock at call time, so
      a lease that elapsed during admission makes the ack late.

    What CONFIRMED / the outcome statuses do NOT mean (deliberate design choices):
    CONFIRMED records that the inbox committed the digest; it is not an
    application-level acknowledgement. Only ADMITTED carries the plaintext. A
    permanent rejection or exhausted retry of the outbox's own authentic bytes
    leaves the row PUBLISHED, and `recover_published` may re-inject it.
    """

    def __init__(
        self,
        admitter: EnvelopeAdmitter,
        outbox: OutboxPublisher | None = None,
        *,
        max_delivery_attempts: int = DEFAULT_MAX_DELIVERY_ATTEMPTS,
        defer_base_s: float = DEFAULT_DEFER_BASE_S,
        defer_cap_s: float = DEFAULT_DEFER_CAP_S,
        max_retention_attempts: int | None = None,
        history_limit: int = DEFAULT_HISTORY_LIMIT,
    ) -> None:
        self._admitter = admitter
        self._outbox = outbox
        self._max_attempts = max(1, int(max_delivery_attempts))
        base = float(defer_base_s)
        if not math.isnan(base) and base < 0.0:
            base = 0.0  # negative base clamped to 0, as before
        self._defer_base = _queue_duration(base, name="defer_base_s", max_s=MAX_DEFER_SECONDS)
        cap = float(defer_cap_s)
        if not math.isnan(cap) and cap < self._defer_base:
            cap = self._defer_base  # cap below base clamped up, as before
        self._defer_cap = _queue_duration(cap, name="defer_cap_s", max_s=MAX_DEFER_SECONDS)
        self._max_retention = (
            DEFAULT_RETENTION_FACTOR * self._max_attempts
            if max_retention_attempts is None
            else max(1, int(max_retention_attempts))
        )
        self._history_limit = max(1, int(history_limit))
        self.admitted: list[tuple[str, bytes, EnvelopeInfo]] = []
        self.rejected: list[DeliveryOutcome] = []
        self.deferred: list[DeliveryOutcome] = []
        self.duplicates: list[DeliveryOutcome] = []

    # --- small helpers -------------------------------------------------------

    def _backoff(self, attempt: int) -> float:
        # Clamp the exponent; 2.0 ** 1024 raises OverflowError, which
        # escaped process_next after ~1025 retained polls of one item.
        exponent = min(max(0, attempt - 1), _MAX_BACKOFF_EXPONENT)
        return min(self._defer_base * (2.0**exponent), self._defer_cap)

    @staticmethod
    def _effective_attempt(token: DeliveryToken) -> int:
        """Delivery attempts that count toward the budget (retention polls excluded)."""
        return max(1, token.delivery_attempt - token.retained_polls)

    def _record(self, log: list[DeliveryOutcome], outcome: DeliveryOutcome) -> DeliveryOutcome:
        _bounded_append(log, outcome, self._history_limit)
        return outcome

    def _inbox_contains(self, frame_digest: str) -> bool | None:
        """Ask the admitter whether these exact bytes were already admitted.

        Returns None when the admitter offers no `contains_digest` or the probe
        itself fails (state unknown).
        """
        probe = getattr(self._admitter, "contains_digest", None)
        if probe is None or not callable(probe):
            return None
        try:
            return bool(probe(frame_digest))
        except Exception:  # noqa: BLE001 - unknown state, never fatal at the edge
            return None

    @staticmethod
    def _dead_letter_detail(
        broker: UntrustedQueueBroker,
        token: DeliveryToken,
        bnow: float | None,
        reason: str,
        error: str,
    ) -> str:
        """Dead-letter and describe what actually happened."""
        dropped_before = broker.dlq_dropped
        if broker.dead_letter(token, reason=reason, now=bnow):
            return error
        if broker.dlq_dropped > dropped_before:
            return (
                f"{error}; DLQ full — entry dropped (dlq_dropped={broker.dlq_dropped}) "
                "and the frame was removed from the broker"
            )
        return (
            f"{error}; broker dead_letter returned False (late/stale token) — copy "
            "remains deliverable"
        )

    def _permanent(
        self,
        broker: UntrustedQueueBroker,
        token: DeliveryToken,
        bnow: float | None,
        status: str,
        error: str,
        *,
        ack_instead: bool = False,
    ) -> DeliveryOutcome:
        if ack_instead:
            detail = error
            if not broker.ack(token, now=bnow):
                detail = (
                    f"{error}; broker ack returned False (late/stale token) — copy "
                    "remains deliverable"
                )
        else:
            detail = self._dead_letter_detail(broker, token, bnow, status, error)
        outcome = DeliveryOutcome(
            msg_id=_outcome_msg_label(token.msg_id),
            status=status,
            error=detail,
            delivery_attempt=token.delivery_attempt,
        )
        return self._record(self.rejected, outcome)

    def _defer_or_dlq(
        self,
        broker: UntrustedQueueBroker,
        token: DeliveryToken,
        bnow: float | None,
        error: str,
    ) -> DeliveryOutcome:
        attempt = self._effective_attempt(token)
        if attempt >= self._max_attempts:
            detail = self._dead_letter_detail(broker, token, bnow, "attempts-exhausted", error)
            outcome = DeliveryOutcome(
                msg_id=_outcome_msg_label(token.msg_id),
                status="DLQ_EXHAUSTED",
                error=detail,
                delivery_attempt=token.delivery_attempt,
            )
            return self._record(self.rejected, outcome)
        detail = error
        if not broker.defer(token, backoff_s=self._backoff(attempt), now=bnow):
            detail = (
                f"{error}; broker defer returned False (late/stale token) — copy "
                "remains deliverable"
            )
        outcome = DeliveryOutcome(
            msg_id=_outcome_msg_label(token.msg_id),
            status="DEFERRED",
            error=detail,
            delivery_attempt=token.delivery_attempt,
        )
        return self._record(self.deferred, outcome)

    def _defer_without_dlq(
        self,
        broker: UntrustedQueueBroker,
        token: DeliveryToken,
        bnow: float | None,
        frame_digest: str,
        status: str,
        error: str,
    ) -> DeliveryOutcome:
        """Transient failure where the frame's payload may ALREADY
        be in the inbox (post-admission confirm/re-read retries, replay-path
        retries, or a fence read on redelivery of an earlier-admitted frame).

        NEVER dead-letters: the broker copy is deferred with backoff so an exact
        redelivery can retry the confirm when storage recovers; an honest
        operator-visible outcome is returned and appended to `self.deferred` —
        NEVER to `self.rejected` (this is not a permanent rejection). The outbox
        row is deliberately left untouched (still PUBLISHED) so the automatic
        recover-and-confirm heal path stays reachable; marking it UNRESOLVED here
        would block that heal. Unlike `_defer_or_dlq`, the delivery-attempt count
        is intentionally NOT checked against max_delivery_attempts, and the poll
        is recorded as a retention poll.
        """
        deferred = broker.defer(
            token,
            backoff_s=self._backoff(token.delivery_attempt),
            now=bnow,
            count_attempt=False,
        )
        detail = error
        if not deferred:
            # Late/stale token (e.g. lease_s=0): the broker released the copy back
            # to the visible pool — it remains deliverable; say so honestly.
            detail = (
                f"{error}; broker defer returned False (late/stale token) — "
                "copy remains deliverable"
            )
        outcome = DeliveryOutcome(
            msg_id=_outcome_msg_label(token.msg_id),
            status=status,
            error=detail,
            delivery_attempt=token.delivery_attempt,
            envelope_sha3=frame_digest,
        )
        return self._record(self.deferred, outcome)

    def _retain_bounded(
        self,
        broker: UntrustedQueueBroker,
        token: DeliveryToken,
        bnow: float | None,
        frame_digest: str,
        error: str,
    ) -> DeliveryOutcome:
        """Retention without DLQ, but only for `max_retention_attempts` polls."""
        if token.delivery_attempt >= self._max_retention:
            detail = self._dead_letter_detail(
                broker,
                token,
                bnow,
                "retention-exhausted",
                f"{error}; retention bound of {self._max_retention} polls reached — "
                "dead-lettered (the outbox row still holds its envelope bytes)",
            )
            outcome = DeliveryOutcome(
                msg_id=_outcome_msg_label(token.msg_id),
                status="DLQ_EXHAUSTED",
                error=detail,
                delivery_attempt=token.delivery_attempt,
                envelope_sha3=frame_digest,
            )
            return self._record(self.rejected, outcome)
        return self._defer_without_dlq(broker, token, bnow, frame_digest, "DEFERRED", error)

    def _unresolved_after_admission(
        self,
        broker: UntrustedQueueBroker,
        token: DeliveryToken,
        bnow: float | None,
        frame_digest: str,
        status: str,
        error: str,
    ) -> DeliveryOutcome:
        """The frame's payload is ALREADY in the inbox, but outbox
        confirmation failed because the row changed concurrently (admit-vs-reissue
        / confirm race). Never dead-letter the already-admitted frame and never
        report a false confirmation: mark the outbox row UNRESOLVED for operator
        reconciliation (best effort), ack the broker copy (it was processed —
        deferring would re-hit the pre-admit digest fence and dead-letter it),
        and return an honest operator-visible outcome.

        Atomic inbox+outbox confirmation is NOT feasible here: the inbox and
        outbox are separate SQLite databases/connections by design, so the
        re-read/fence + UNRESOLVED strategy is used instead. Residual: if marking UNRESOLVED itself fails transiently, the
        row keeps its concurrent state and the error is surfaced honestly in the
        outcome; the operator still sees the admitted payload vs. row mismatch.
        `mark_unresolved` is not version-fenced (deliberate design choice), so a
        newer reissued version is also marked UNRESOLVED; that is what keeps it
        from being relayed and admitted automatically. The outcome carries no
        plaintext even when this delivery admitted it (deliberate design choice).
        """
        detail = error
        if self._outbox is not None:
            try:
                self._outbox.mark_unresolved(
                    token.msg_id,
                    reason=(
                        "admit/confirm race — operator reconciliation required: "
                        f"{error}"
                    )[:500],
                )
            except AdmissionError as exc:
                # Includes QueueRetryableError (subclass): surface honestly.
                detail = f"{error}; mark_unresolved failed: {exc}"
        acked = broker.ack(token, now=bnow)
        if not acked:
            # Late/stale token (e.g. lease_s=0 or a cross-consumer
            # lease reclaim) — the broker released the copy back to the visible
            # pool, so it WILL be redelivered. Surface that honestly; the fence's
            # UNRESOLVED-row branch handles that redelivery.
            detail = (
                f"{detail}; broker ack returned False (late/stale token) — copy "
                "remains deliverable and will be redelivered"
            )
        return DeliveryOutcome(
            msg_id=_outcome_msg_label(token.msg_id),
            status=status,
            error=detail,
            delivery_attempt=token.delivery_attempt,
            envelope_sha3=frame_digest,
        )

    # --- fence ---------------------------------------------------------------

    def _fence(
        self,
        broker: UntrustedQueueBroker,
        token: DeliveryToken,
        bnow: float | None,
        frame_digest: str,
    ) -> tuple[OutboxRecord | None, DeliveryOutcome | None]:
        """Outbox digest/version fence. Returns (record, early_outcome).

        The broker msg_id is only an untrusted lookup hint; the frame must match
        the CURRENT outbox row. `early_outcome` is set when the frame must not
        reach the admitter.
        """
        if self._outbox is None:
            return None, None
        try:
            record = self._outbox.get_record(token.msg_id)
        except QueueRetryableError as exc:
            # Transient outbox read failure. On a redelivery the
            # frame may have been admitted by an EARLIER delivery (crash window),
            # so a bounded-attempt DLQ here could destroy an already-admitted
            # frame. Retain without DLQ — the fence re-validates on every pass.
            return None, self._defer_without_dlq(
                broker,
                token,
                bnow,
                frame_digest,
                "DEFERRED",
                f"outbox read failed (transient; frame retained without DLQ — "
                f"admission state unknown at the fence): {exc}",
            )
        if record is None:
            return None, self._permanent(
                broker,
                token,
                bnow,
                "REJECTED_UNKNOWN",
                f"no outbox row for broker msg_id {token.msg_id!r}; "
                "relabelled/unknown frame is never admitted or confirmed",
            )
        if record.status == "UNRESOLVED":
            # Operator reconciliation in progress (including rows marked by
            # _unresolved_after_admission after an admit/confirm race whose broker
            # ack failed). Classify instead of retaining everything forever.
            in_inbox = self._inbox_contains(frame_digest)
            if in_inbox is True:
                acked = broker.ack(token, now=bnow)
                detail = (
                    f"outbox row for {token.msg_id!r} is UNRESOLVED (operator "
                    "reconciliation in progress); these exact bytes are already in "
                    "the inbox, so the copy is acked as a duplicate and never confirmed"
                )
                if not acked:
                    detail += (
                        "; broker ack returned False (late/stale token) — copy "
                        "remains deliverable"
                    )
                outcome = DeliveryOutcome(
                    msg_id=_outcome_msg_label(token.msg_id),
                    status="DUPLICATE_UNRESOLVED",
                    error=detail,
                    delivery_attempt=token.delivery_attempt,
                    envelope_sha3=frame_digest,
                )
                return record, self._record(self.duplicates, outcome)
            if in_inbox is False and frame_digest != record.envelope_sha3:
                return record, self._permanent(
                    broker,
                    token,
                    bnow,
                    "REJECTED_STALE",
                    f"frame digest matches neither the UNRESOLVED outbox row for "
                    f"{token.msg_id!r} nor any admitted envelope; unrelated/stale "
                    "bytes rejected",
                )
            return record, self._retain_bounded(
                broker,
                token,
                bnow,
                frame_digest,
                f"outbox row for {token.msg_id!r} is UNRESOLVED (operator "
                "reconciliation in progress); frame retained without DLQ "
                f"(bounded to {self._max_retention} polls)",
            )
        if record.envelope_sha3 != frame_digest:
            if self._inbox_contains(frame_digest) is True:
                # An earlier admission of these exact bytes (e.g. ack
                # failure, then reissue). Nothing to keep: ack, do not dead-letter.
                return record, self._permanent(
                    broker,
                    token,
                    bnow,
                    "REJECTED_STALE",
                    f"frame digest does not match the current outbox row for "
                    f"{token.msg_id!r}; these bytes are already in the inbox "
                    "(earlier admission), so the stale copy is acked instead of "
                    "dead-lettered",
                    ack_instead=True,
                )
            return record, self._permanent(
                broker,
                token,
                bnow,
                "REJECTED_STALE",
                f"frame digest does not match the current outbox row for "
                f"{token.msg_id!r}; stale/relabelled frame rejected",
            )
        if record.status == "PENDING":
            # Publish-crash window: the frame was enqueued but the relay
            # crashed before marking the row PUBLISHED. A healthy frame must NEVER
            # be dead-lettered merely for PENDING-window defers — this path
            # bypasses the attempts check entirely and does not
            # consume the attempt budget either. The frame stays deliverable until
            # an operator relay pass (publish_pending / reconcile_relay) marks the
            # row PUBLISHED. Residual (documented, deliberate): if no relay
            # ever re-runs, the frame remains in the broker indefinitely.
            detail = (
                f"outbox row for {token.msg_id!r} still PENDING (relay mid-flight); "
                "PENDING-window defers never dead-letter"
            )
            if not broker.defer(
                token,
                backoff_s=self._backoff(token.delivery_attempt),
                now=bnow,
                count_attempt=False,
            ):
                detail += (
                    "; broker defer returned False (late/stale token) — copy "
                    "remains deliverable"
                )
            outcome = DeliveryOutcome(
                msg_id=_outcome_msg_label(token.msg_id),
                status="DEFERRED",
                error=detail,
                delivery_attempt=token.delivery_attempt,
            )
            return record, self._record(self.deferred, outcome)
        if record.status not in ("PUBLISHED", "CONFIRMED"):
            return record, self._permanent(
                broker,
                token,
                bnow,
                "REJECTED_STALE",
                f"outbox row for {token.msg_id!r} is {record.status}; "
                "frame is not deliverable",
            )
        return record, None

    # --- main loop step ------------------------------------------------------

    def process_next(
        self,
        broker: UntrustedQueueBroker,
        *,
        now: float | None = None,
    ) -> DeliveryOutcome:
        ts = _queue_now(now)  # validate an explicit `now` before touching the broker
        # With the default clock every broker call reads the clock itself
        # (a lease that elapsed during admission makes the ack late); an explicit
        # `now` is used for every call of this step, as before.
        bnow: float | None = None if now is None else ts
        polled = broker.poll(now=bnow)
        if polled is None:
            return DeliveryOutcome(msg_id="", status="EMPTY")
        token, raw_bytes = polled
        frame_digest = hashlib.sha3_256(raw_bytes).hexdigest()

        record, early = self._fence(broker, token, bnow, frame_digest)
        if early is not None:
            return early

        try:
            plaintext, info = self._admitter.admit(raw_bytes, msg_id=token.msg_id)
        except QueueRetryableError as exc:
            # Do not take "retryable" as proof that nothing was committed.
            # If the admitter can tell us the digest is now in the inbox, the
            # write landed (or a concurrent delivery admitted it): never DLQ.
            in_inbox = self._inbox_contains(frame_digest)
            if in_inbox is True:
                return self._defer_without_dlq(
                    broker,
                    token,
                    bnow,
                    frame_digest,
                    "ADMITTED_UNRESOLVED",
                    "admit() reported a transient failure but the inbox holds this "
                    "envelope digest (the write landed, or a concurrent delivery "
                    "admitted it); the plaintext is not available to this delivery; "
                    f"retained without DLQ so the redelivery confirms via replay dedup: {exc}",
                )
            state = (
                "does not hold"
                if in_inbox is False
                else "cannot report whether it holds"
            )
            return self._defer_or_dlq(
                broker,
                token,
                bnow,
                f"transient storage failure (the inbox {state} this digest): {exc}",
            )
        except ReplayAdmissionError as exc:
            # Exact-redelivery dedup (TYPED, digest-keyed): the inbox
            # already holds this exact envelope digest. Only this error class may
            # take the dedup/auto-confirm path below.
            if self._outbox is None:
                # An exact replay is harmless; ack it instead of spending
                # DLQ capacity (which could push real poison entries out).
                return self._permanent(
                    broker,
                    token,
                    bnow,
                    "REJECTED_REPLAY",
                    f"{exc}; exact replay of an admitted envelope — acked, not "
                    "dead-lettered",
                    ack_instead=True,
                )
            return self._after_replay(broker, token, bnow, frame_digest, exc)
        except AdmissionError as exc:
            # NON-replay admission rejection (e.g. header-hash
            # conflict). Never treated as exact-replay dedup and never marks an
            # outbox row CONFIRMED. Classified permanent: these are deterministic
            # integrity/state rejections that do not heal on retry (transient
            # storage failures are QueueRetryableError, caught above).
            return self._permanent(broker, token, bnow, "REJECTED_ADMISSION", str(exc))
        except (PolicyViolationError, KeyValidationError) as exc:
            # Transient by policy: policy/key failures may resolve on retry
            # (cutover, key rotation) — defer with backoff instead of destroying
            # the message.
            return self._defer_or_dlq(
                broker, token, bnow, f"transient policy/key failure: {exc}"
            )
        except EnvelopeFormatError as exc:
            return self._permanent(broker, token, bnow, "REJECTED_FORMAT", str(exc))
        except (AuthenticationError, DecryptionError) as exc:
            return self._permanent(broker, token, bnow, "REJECTED_CRYPTO", str(exc))
        except Exception as exc:  # consumer-edge containment — NOT BaseException
            return self._defer_or_dlq(
                broker, token, bnow, f"unexpected {type(exc).__name__}: {exc}"
            )

        return self._after_admit(broker, token, bnow, frame_digest, record, plaintext, info)

    def _after_replay(
        self,
        broker: UntrustedQueueBroker,
        token: DeliveryToken,
        bnow: float | None,
        frame_digest: str,
        exc: ReplayAdmissionError,
    ) -> DeliveryOutcome:
        """Typed replay with an outbox: confirm the CURRENT row if it still matches."""
        outbox = self._outbox
        if outbox is None:  # explicit (not assert): must also hold under `python -O`
            raise AdmissionError("internal error: replay confirm path without an outbox")
        try:
            current = outbox.get_record(token.msg_id)
        except QueueRetryableError as exc2:
            # Replay dedup already fired, so the payload IS in the
            # inbox — never dead-letter on a transient re-read failure.
            return self._defer_without_dlq(
                broker,
                token,
                bnow,
                frame_digest,
                "DUPLICATE_UNRESOLVED",
                f"outbox re-read failed after replay dedup (transient; payload "
                f"already in inbox, retained without DLQ): {exc2}",
            )
        if current is None or current.envelope_sha3 != frame_digest:
            # Admit-vs-reissue: the payload IS in the inbox but the outbox row moved on
            # (concurrent reissue). Never dead-letter the already-admitted frame.
            return self._unresolved_after_admission(
                broker,
                token,
                bnow,
                frame_digest,
                "DUPLICATE_UNRESOLVED",
                f"replay dedup fired but the outbox row changed concurrently: {exc}",
            )
        # Safe duplicate redelivery (e.g. crash after inbox commit, before broker
        # ack): auto-confirm idempotently — the digest must match the CURRENT row,
        # so unknown/relabelled/stale frames can never confirm.
        try:
            outbox.mark_confirmed(
                token.msg_id,
                envelope_sha3=frame_digest,
                version=current.version,
                note="duplicate-redelivery",
            )
        except QueueRetryableError as exc3:
            return self._defer_without_dlq(
                broker,
                token,
                bnow,
                frame_digest,
                "DUPLICATE_UNRESOLVED",
                f"confirm retry after replay dedup (transient; payload already "
                f"in inbox, retained without DLQ): {exc3}",
            )
        except AdmissionError as exc4:
            return self._unresolved_after_admission(
                broker,
                token,
                bnow,
                frame_digest,
                "DUPLICATE_UNRESOLVED",
                f"confirmation failed after replay dedup: {exc4}",
            )
        detail = str(exc)
        if not broker.ack(token, now=bnow):
            detail = (
                f"{detail}; broker ack returned False (late/stale token) — copy "
                "remains deliverable; its redelivery dedups again"
            )
        outcome = DeliveryOutcome(
            msg_id=_outcome_msg_label(token.msg_id),
            status="DUPLICATE_SAFE",
            error=detail,
            delivery_attempt=token.delivery_attempt,
            envelope_sha3=frame_digest,
        )
        return self._record(self.duplicates, outcome)

    def _after_admit(
        self,
        broker: UntrustedQueueBroker,
        token: DeliveryToken,
        bnow: float | None,
        frame_digest: str,
        record: OutboxRecord | None,
        plaintext: bytes,
        info: EnvelopeInfo,
    ) -> DeliveryOutcome:
        """The inbox committed this frame: confirm (fenced) and ack."""
        self.admitted.append((_outcome_msg_label(token.msg_id), plaintext, info))
        if self._outbox is not None and record is not None:
            # RE-READ the row before confirming — the pre-admit read
            # (`record`) may be stale if an operator reissued concurrently during
            # admit() (admit-vs-reissue race). Confirm only against the fresh row.
            try:
                current = self._outbox.get_record(token.msg_id)
            except QueueRetryableError as exc:
                return self._defer_without_dlq(
                    broker,
                    token,
                    bnow,
                    frame_digest,
                    "ADMITTED_UNRESOLVED",
                    f"confirm re-read failed after admission (transient; payload "
                    f"already in inbox, retained without DLQ): {exc}",
                )
            if (
                current is not None
                and current.status in ("PUBLISHED", "CONFIRMED")
                and current.envelope_sha3 == frame_digest
                and current.version == record.version
            ):
                try:
                    self._outbox.mark_confirmed(
                        token.msg_id,
                        envelope_sha3=frame_digest,
                        version=current.version,
                        note="admitted",
                    )
                except QueueRetryableError as exc:
                    return self._defer_without_dlq(
                        broker,
                        token,
                        bnow,
                        frame_digest,
                        "ADMITTED_UNRESOLVED",
                        f"confirm retry after admission (transient; payload already "
                        f"in inbox, retained without DLQ): {exc}",
                    )
                except AdmissionError as exc:
                    return self._unresolved_after_admission(
                        broker,
                        token,
                        bnow,
                        frame_digest,
                        "ADMITTED_UNRESOLVED",
                        f"confirmation failed after admission: {exc}",
                    )
            else:
                # The row changed during admission (concurrent reissue/confirm).
                # The frame WAS admitted to the inbox — never dead-letter it and
                # never report a false confirmation: mark UNRESOLVED, ack the
                # processed copy, and return an honest outcome. Marking UNRESOLVED
                # also blocks automatic re-relay of the reissued row (no double admit).
                return self._unresolved_after_admission(
                    broker,
                    token,
                    bnow,
                    frame_digest,
                    "ADMITTED_UNRESOLVED",
                    "outbox row changed during admission (concurrent reissue/confirm): "
                    f"row now status={current.status if current else None!r} "
                    f"version={current.version if current else None!r} "
                    f"digest_match={current is not None and current.envelope_sha3 == frame_digest}",
                )
        detail: str | None = None
        if not broker.ack(token, now=bnow):
            detail = (
                "broker ack returned False (late/stale token: the lease elapsed "
                "before the ack) — copy remains deliverable; its redelivery dedups "
                "via the inbox"
            )
        return DeliveryOutcome(
            msg_id=_outcome_msg_label(token.msg_id),
            status="ADMITTED",
            suite_id=int(info.suite.suite_id),
            plaintext=plaintext,
            error=detail,
            delivery_attempt=token.delivery_attempt,
            envelope_sha3=frame_digest,
        )


@dataclass(slots=True)
class QueueDemoReport:
    """Summary of adversarial broker + outbox/inbox simulation invariants."""

    admitted_msg_ids: list[str]
    rejected_outcomes: list[dict[str, Any]]
    deferred_preserved_msg_id: str
    cutover_reissued_msg_id: str
    cutover_reissue_count: int
    invariants_verified: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "admitted_msg_ids": list(self.admitted_msg_ids),
            "rejected_outcomes": list(self.rejected_outcomes),
            "deferred_preserved_msg_id": self.deferred_preserved_msg_id,
            "cutover_reissued_msg_id": self.cutover_reissued_msg_id,
            "cutover_reissue_count": self.cutover_reissue_count,
            "invariants_verified": dict(self.invariants_verified),
        }


class _DemoInvariantError(PQEnvError):
    """A queue-demo step did not behave as the scripted scenario requires."""


def _demo_require(condition: bool, what: str) -> None:
    """Explicit demo check that also runs under `python -O`.

    Every side effect is performed BEFORE the check, never inside it.
    """
    if not condition:
        raise _DemoInvariantError(f"queue demo step failed: {what}")


class _DemoSuiteRoutedAdmitter:
    """Demo-only admitter: one `SqliteInboxAdmitter` per suite over ONE inbox DB.

    The cutover frame is sealed under the legacy suite, so the receiving
    side must hold a legacy-suite key for it to be admissible at all; otherwise
    the demo's "deferred by the policy retirement" step would be deferred for a
    key reason. Both admitters share the same inbox database, so digest dedup
    and the header-hash conflict check stay global.
    """

    def __init__(
        self,
        primary: SqliteInboxAdmitter,
        by_suite: dict[int, SqliteInboxAdmitter],
    ) -> None:
        self._primary = primary
        self._by_suite = dict(by_suite)

    @property
    def policy(self) -> PeerPolicy:
        return self._primary.policy

    @policy.setter
    def policy(self, value: PeerPolicy) -> None:
        self._primary.policy = value
        for admitter in self._by_suite.values():
            admitter.policy = value

    def admit(
        self,
        envelope_bytes: bytes,
        *,
        msg_id: str | None = None,
    ) -> tuple[bytes, EnvelopeInfo]:
        target = self._primary
        try:
            suite_id = int(inspect_envelope(envelope_bytes).suite.suite_id)
        except PQEnvError:
            suite_id = None  # the primary admitter raises the real typed error
        if suite_id is not None:
            target = self._by_suite.get(suite_id, self._primary)
        return target.admit(envelope_bytes, msg_id=msg_id)

    def contains_digest(self, envelope_sha3: str) -> bool:
        return self._primary.contains_digest(envelope_sha3)

    def close(self) -> None:
        for admitter in self._by_suite.values():
            if admitter is not self._primary:
                admitter.close()
        self._primary.close()


def _run_demo_in_dir(work_dir: Path) -> QueueDemoReport:
    suite_v1 = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
    suite_p384 = SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384

    sender_p384 = generate_signing_keypair(suite_p384)
    recip_p384 = generate_encryption_keypair(suite_p384)
    sender_legacy = generate_signing_keypair(suite_v1)
    recip_legacy = generate_encryption_keypair(suite_v1)

    policy = PeerPolicy.default(
        "queue-demo",
        allowed_suites=(suite_v1, suite_p384),
        required_context="queue:orders",
    )

    broker = UntrustedQueueBroker()
    outbox = OutboxPublisher(work_dir / "outbox.sqlite")
    inbox_p384 = SqliteInboxAdmitter(
        work_dir / "inbox.sqlite",
        recipient=recip_p384,
        sender=sender_p384.public,
        policy=policy,
        expected_context="queue:orders",
    )
    inbox_legacy = SqliteInboxAdmitter(
        work_dir / "inbox.sqlite",
        recipient=recip_legacy,
        sender=sender_legacy.public,
        policy=policy,
        expected_context="queue:orders",
    )
    inbox = _DemoSuiteRoutedAdmitter(
        inbox_p384, {int(suite_p384): inbox_p384, int(suite_v1): inbox_legacy}
    )
    # Outbox attached: digest fence + auto-confirm are active for this endpoint.
    endpoint = QueueEndpoint(inbox, outbox)

    drain_bound = 64
    try:
        # 1. Enqueue 3 normal P-384 hybrid messages into the durable WAL outbox.
        for idx in (1, 2, 3):
            mid = f"msg-{idx}"
            env = seal_envelope(
                f"order-payload-{idx}".encode("utf-8"),
                sender=sender_p384,
                recipient=recip_p384.public,
                context="queue:orders",
                policy=policy,
            )
            outbox.enqueue_envelope(mid, int(suite_p384), env)
        first_publish = outbox.publish_pending(broker)
        _demo_require(first_publish == ["msg-1", "msg-2", "msg-3"], "initial relay")

        # 2. Prove non-cumulative token ack/defer: poll msg-1, defer it, deliver msg-2!
        polled_1 = broker.poll(now=100.0)
        if polled_1 is None:
            raise _DemoInvariantError("queue demo step failed: poll of msg-1 returned nothing")
        tok_1, _ = polled_1
        _demo_require(tok_1.msg_id == "msg-1", "first poll delivers msg-1")
        deferred_1 = broker.defer(tok_1, backoff_s=5.0, now=100.0)
        _demo_require(deferred_1, "defer of msg-1")

        # Next poll at t=101 delivers msg-2 (msg-1 is deferred until t=105).
        out_2 = endpoint.process_next(broker, now=101.0)
        _demo_require(out_2.status == "ADMITTED" and out_2.msg_id == "msg-2", "msg-2 admitted")
        rec_2 = outbox.get_record("msg-2")
        _demo_require(rec_2 is not None and rec_2.status == "CONFIRMED", "msg-2 auto-confirmed")

        # msg-1 MUST still be in the broker (no cumulative offset skip!)
        defer_preserved = "msg-1" in broker.list_msg_ids()

        # 3. Reorder remaining pending items & tamper with a byte on msg-3
        broker.reorder_pending()
        tampered = broker.inject_tamper_byte(100, msg_id="msg-3")
        _demo_require(tampered, "tamper msg-3")

        # 4. Inject duplicate of msg-2 (already admitted) and malformed garbage
        duplicated = broker.inject_duplicate("msg-2")
        _demo_require(duplicated, "duplicate msg-2")
        broker.inject_garbage(b"NOT_A_PQEV1_ENVELOPE", msg_id="garbage-1")

        # Bounded drain at t=110 (msg-1 is visible again since t=105).
        drained_clean = False
        for _ in range(drain_bound):
            res = endpoint.process_next(broker, now=110.0)
            if res.status == "EMPTY":
                drained_clean = True
                break
        _demo_require(drained_clean, "first bounded drain terminates")
        rec_1 = outbox.get_record("msg-1")
        _demo_require(rec_1 is not None and rec_1.status == "CONFIRMED", "msg-1 confirmed")

        # 5. Cutover scenario: msg-cutover sealed under 0x0001 to the receiver's
        # legacy-suite key, published, then the policy retires 0x0001 while the
        # frame is in flight. The retirement is the ONLY reason it is deferred.
        cutover_id = "msg-cutover"
        legacy_env = seal_envelope(
            b"cutover-payload",
            sender=sender_legacy,
            recipient=recip_legacy.public,
            context="queue:orders",
            policy=policy,
        )
        outbox.enqueue_envelope(cutover_id, int(suite_v1), legacy_env)
        cut_publish = outbox.publish_pending(broker)
        _demo_require(cut_publish == [cutover_id], "cutover relay")
        policy_v2 = policy.retire_suite(suite_v1)
        inbox.policy = policy_v2

        # In-flight legacy frame under the retired policy: transient DEFERRED with
        # backoff — not acked/destroyed.
        cut_out = endpoint.process_next(broker, now=120.0)
        _demo_require(
            cut_out.status == "DEFERRED" and cut_out.msg_id == cutover_id,
            "legacy frame deferred under the retired policy",
        )
        rec_cut_pub = outbox.get_record(cutover_id)
        _demo_require(
            rec_cut_pub is not None and rec_cut_pub.status == "PUBLISHED",
            "cutover row still PUBLISHED",
        )

        # Operator reconciliation: UNRESOLVED -> authorized reissue (version fence).
        outbox.mark_unresolved(cutover_id, reason="suite 0x0001 retired during cutover")
        reissued_env = seal_envelope(
            b"cutover-payload",
            sender=sender_p384,
            recipient=recip_p384.public,
            context="queue:orders",
            policy=policy_v2,
        )
        rec_reissued = outbox.authorize_reissue(cutover_id, int(suite_p384), reissued_env)
        _demo_require(
            rec_reissued.reissue_count == 1
            and rec_reissued.version == 1
            and rec_reissued.status == "PENDING",
            "authorized reissue bumps the version fence",
        )
        reissue_publish = outbox.publish_pending(broker)
        _demo_require(reissue_publish == [cutover_id], "reissue relay")

        # 6. Bounded drain at t=130: the reissued frame is admitted + auto-confirmed;
        # the stale pre-reissue copy is digest-fenced (REJECTED_STALE) + dead-lettered.
        drained_clean_2 = False
        for _ in range(drain_bound):
            res = endpoint.process_next(broker, now=130.0)
            if res.status == "EMPTY":
                drained_clean_2 = True
                break
        _demo_require(drained_clean_2, "second bounded drain terminates")
        rec_cut = outbox.get_record(cutover_id)
        _demo_require(
            rec_cut is not None and rec_cut.status == "CONFIRMED" and rec_cut.version == 1,
            "reissued cutover row confirmed at version 1",
        )

        admitted_ids = [mid for mid, _, _ in endpoint.admitted]
        rejected_dicts = [
            {
                "msg_id": r.msg_id,
                "status": r.status,
                "error": r.error,
            }
            for r in endpoint.rejected
        ]
        rejected_statuses = [r.status for r in endpoint.rejected]
        deferred_statuses = [d.status for d in endpoint.deferred]
        auto_confirmed = True
        for mid in ("msg-1", "msg-2", cutover_id):
            rec = outbox.get_record(mid)
            if rec is None or rec.status != "CONFIRMED":
                auto_confirmed = False
        invariants = {
            "non_cumulative_defer_preserved": defer_preserved and "msg-1" in admitted_ids,
            "duplicate_redelivery_deduped": (
                any(d.status == "DUPLICATE_SAFE" for d in endpoint.duplicates)
                and rec_2 is not None
                and rec_2.status == "CONFIRMED"
            ),
            "tampered_frame_rejected": any(
                r.msg_id == "msg-3" and r.status == "REJECTED_STALE"
                for r in endpoint.rejected
            ),
            "garbage_frame_rejected": "REJECTED_UNKNOWN" in rejected_statuses,
            "transient_policy_deferred_not_lost": (
                "DEFERRED" in deferred_statuses and cutover_id in admitted_ids
            ),
            "stale_reissue_copy_rejected": rejected_statuses.count("REJECTED_STALE") >= 2,
            "cutover_reissue_same_msg_id_admitted": (
                cutover_id in admitted_ids and rec_reissued.reissue_count == 1
            ),
            "auto_confirm_on_admit": auto_confirmed,
            "bounded_drain_terminated": drained_clean and drained_clean_2,
        }
        return QueueDemoReport(
            admitted_msg_ids=admitted_ids,
            rejected_outcomes=rejected_dicts,
            deferred_preserved_msg_id="msg-1",
            cutover_reissued_msg_id=cutover_id,
            cutover_reissue_count=rec_reissued.reissue_count,
            invariants_verified=invariants,
        )
    finally:
        inbox.close()
        outbox.close()


def run_adversarial_queue_demo(db_dir: str | Path | None = None) -> QueueDemoReport:
    """Run an end-to-end adversarial untrusted broker & outbox/inbox demonstration."""
    if db_dir is not None:
        target = Path(db_dir)
        target.mkdir(parents=True, exist_ok=True)
        return _run_demo_in_dir(target)
    with tempfile.TemporaryDirectory(prefix="pqenv_queue_demo_") as tmp:
        return _run_demo_in_dir(Path(tmp))
