# SPDX-License-Identifier: Apache-2.0
"""Regression tests for `pqenv/queue_sim.py`.

Each test pins one queue hardening property (dedup ordering, fence handling,
reconcile behavior, transaction rollback, thread serialization, time base and
lease bounds, DLQ reporting, transactional write results, and the demo under
`python -O`).

Synthetic keys and payloads only. SQLite files live under pytest's tmp_path.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

import pqenv.queue_sim as qs
from pqenv.envelope import EnvelopeInfo, inspect_envelope, open_envelope, seal_envelope
from pqenv.errors import AdmissionError, EnvelopeFormatError, PolicyViolationError
from pqenv.keys import generate_encryption_keypair, generate_signing_keypair
from pqenv.policy import PeerPolicy
from pqenv.queue_sim import (
    OutboxPublisher,
    OutboxRecord,
    QueueEndpoint,
    QueueRetryableError,
    QueueTimeBaseError,
    SqliteInboxAdmitter,
    UntrustedQueueBroker,
    run_adversarial_queue_demo,
)
from pqenv.suites import SuiteId

SUITE_P384 = SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384
SUITE_V1 = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
CONTEXT = "queue:test-queue"
PROTO_ROOT = Path(__file__).resolve().parents[1]


def _digest(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def _policy(*suites: SuiteId) -> PeerPolicy:
    allowed = tuple(suites) if suites else (SUITE_P384,)
    return PeerPolicy.default("test-queue", allowed_suites=allowed, required_context=CONTEXT)


class _St:
    """Synthetic keys + broker + outbox + inbox + endpoint for one test."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        with_outbox: bool = True,
        broker: UntrustedQueueBroker | None = None,
        endpoint_kwargs: dict[str, Any] | None = None,
    ) -> None:
        self.tmp_path = tmp_path
        self.suite = SUITE_P384
        self.sender = generate_signing_keypair(self.suite)
        self.recip = generate_encryption_keypair(self.suite)
        self.policy = _policy(self.suite)
        self.broker = broker if broker is not None else UntrustedQueueBroker()
        self.outbox = OutboxPublisher(tmp_path / "outbox.sqlite")
        self.inbox = SqliteInboxAdmitter(
            tmp_path / "inbox.sqlite",
            recipient=self.recip,
            sender=self.sender.public,
            policy=self.policy,
            expected_context=CONTEXT,
        )
        self.endpoint = QueueEndpoint(
            self.inbox,
            self.outbox if with_outbox else None,
            **(endpoint_kwargs or {}),
        )

    def seal(self, payload: bytes) -> bytes:
        return seal_envelope(
            payload,
            sender=self.sender,
            recipient=self.recip.public,
            context=CONTEXT,
            policy=self.policy,
        )

    def publish(self, msg_id: str, envelope: bytes) -> None:
        self.outbox.enqueue_envelope(msg_id, int(self.suite), envelope)
        assert self.outbox.publish_pending(self.broker) == [msg_id]

    def drain(self, *, now: float, bound: int = 32, step: float = 0.0) -> list[str]:
        statuses: list[str] = []
        t = now
        for _ in range(bound):
            out = self.endpoint.process_next(self.broker, now=t)
            statuses.append(out.status)
            if out.status == "EMPTY":
                break
            t += step
        return statuses

    def inbox_rows(self) -> int:
        row = self.inbox._conn.execute("SELECT COUNT(*) FROM inbox_seen_hashes").fetchone()
        assert row is not None
        return int(row[0])

    def close(self) -> None:
        self.inbox.close()
        self.outbox.close()


class _OpenSpy:
    """Counts calls to `open_envelope` as seen from inside `pqenv.queue_sim`."""

    def __init__(self) -> None:
        self.calls = 0
        self.real = open_envelope

    def __call__(self, data: bytes, **kwargs: Any) -> tuple[bytes, EnvelopeInfo]:
        self.calls += 1
        return self.real(data, **kwargs)


# ---------------------------------------------------------------------------
# An already-admitted frame is deduplicated BEFORE any policy/key/
# decrypt work, so a cutover or key rotation can never dead-letter it.
# ---------------------------------------------------------------------------


def test_redelivery_after_suite_retirement_dedups_without_decrypt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    st = _St(tmp_path)
    try:
        env = st.seal(b"payload-dedup-retire")
        st.publish("m1", env)
        # Crash window: the inbox committed, the consumer died before ack/confirm,
        # and the in-memory broker was lost with it.
        st.inbox.admit(env, msg_id="m1")
        # Cutover: the suite is retired before the consumer restarts.
        st.inbox.policy = st.policy.retire_suite(st.suite)
        fresh = UntrustedQueueBroker()
        assert st.outbox.recover_published(fresh) == ["m1"]
        spy = _OpenSpy()
        monkeypatch.setattr("pqenv.queue_sim.open_envelope", spy)
        out = st.endpoint.process_next(fresh, now=10.0)
        assert out.status == "DUPLICATE_SAFE"
        assert spy.calls == 0  # zero decrypt/verify work on an exact redelivery
        rec = st.outbox.get_record("m1")
        assert rec is not None and rec.status == "CONFIRMED"
        assert fresh.dlq_count() == 0
        assert fresh.total_count() == 0
        assert st.inbox_rows() == 1
    finally:
        st.close()


def test_redelivery_after_key_rotation_dedups_without_decrypt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    st = _St(tmp_path)
    rotated: SqliteInboxAdmitter | None = None
    try:
        env = st.seal(b"payload-dedup-rotate")
        st.publish("m1", env)
        st.inbox.admit(env, msg_id="m1")  # admitted, then crash before ack/confirm
        # Restart with a ROTATED recipient key over the same inbox database.
        rotated = SqliteInboxAdmitter(
            tmp_path / "inbox.sqlite",
            recipient=generate_encryption_keypair(st.suite),
            sender=st.sender.public,
            policy=st.policy,
            expected_context=CONTEXT,
        )
        endpoint = QueueEndpoint(rotated, st.outbox)
        fresh = UntrustedQueueBroker()
        assert st.outbox.recover_published(fresh) == ["m1"]
        spy = _OpenSpy()
        monkeypatch.setattr("pqenv.queue_sim.open_envelope", spy)
        out = endpoint.process_next(fresh, now=10.0)
        assert out.status == "DUPLICATE_SAFE"
        assert spy.calls == 0
        rec = st.outbox.get_record("m1")
        assert rec is not None and rec.status == "CONFIRMED"
        assert fresh.dlq_count() == 0
        assert fresh.total_count() == 0
    finally:
        if rotated is not None:
            rotated.close()
        st.close()


def test_inbox_contains_digest_probe(tmp_path: Path) -> None:
    st = _St(tmp_path, with_outbox=False)
    try:
        env = st.seal(b"payload-contains")
        assert st.inbox.contains_digest(_digest(env)) is False
        st.inbox.admit(env, msg_id="c1")
        assert st.inbox.contains_digest(_digest(env)) is True
    finally:
        st.close()


# ---------------------------------------------------------------------------
# The UNRESOLVED fence branch checks the digest, consults the inbox,
# and is bounded — it can no longer hold arbitrary bytes forever.
# ---------------------------------------------------------------------------


def test_unresolved_fence_rejects_unrelated_bytes(tmp_path: Path) -> None:
    st = _St(tmp_path)
    try:
        env = st.seal(b"payload-unres")
        st.publish("u1", env)
        st.outbox.mark_unresolved("u1", reason="operator investigation")
        st.broker.inject_garbage(b"NOT_AN_ENVELOPE_BUT_LABELLED_u1", msg_id="u1", priority=10)
        out = st.endpoint.process_next(st.broker, now=1.0)
        assert out.status == "REJECTED_STALE"
        assert [e.reason for e in st.broker.dead_letters] == ["REJECTED_STALE"]
        rec = st.outbox.get_record("u1")
        assert rec is not None and rec.status == "UNRESOLVED"
    finally:
        st.close()


def test_unresolved_fence_retention_is_bounded(tmp_path: Path) -> None:
    st = _St(
        tmp_path,
        endpoint_kwargs={"max_retention_attempts": 3, "defer_base_s": 0.0},
    )
    try:
        env = st.seal(b"payload-unres-bounded")
        st.publish("u1", env)
        st.outbox.mark_unresolved("u1", reason="operator investigation")
        statuses = st.drain(now=1.0, bound=8)
        assert statuses == ["DEFERRED", "DEFERRED", "DLQ_EXHAUSTED", "EMPTY"]
        assert [e.reason for e in st.broker.dead_letters] == ["retention-exhausted"]
        rec = st.outbox.get_record("u1")
        # The durable row still holds the bytes: dead-lettering the broker copy
        # loses nothing the operator cannot see.
        assert rec is not None and rec.status == "UNRESOLVED"
        assert rec.envelope_bytes == env
    finally:
        st.close()


def test_unresolved_fence_acks_inbox_contained_copy(tmp_path: Path) -> None:
    st = _St(tmp_path)
    try:
        env = st.seal(b"payload-unres-in-inbox")
        st.publish("u1", env)
        st.inbox.admit(env, msg_id="u1")  # already admitted (crash window)
        st.outbox.mark_unresolved("u1", reason="operator investigation")
        out = st.endpoint.process_next(st.broker, now=1.0)
        assert out.status == "DUPLICATE_UNRESOLVED"
        assert st.broker.total_count() == 0  # acked: the payload is in the inbox
        assert st.broker.dlq_count() == 0
        assert len(st.endpoint.duplicates) == 1
        rec = st.outbox.get_record("u1")
        assert rec is not None and rec.status == "UNRESOLVED"  # never auto-confirmed
    finally:
        st.close()


def test_unresolved_garbage_cannot_exhaust_broker_depth(tmp_path: Path) -> None:
    st = _St(
        tmp_path,
        broker=UntrustedQueueBroker(max_depth=8),
        endpoint_kwargs={"defer_base_s": 0.0},
    )
    try:
        env = st.seal(b"payload-depth")
        st.publish("u1", env)
        st.outbox.mark_unresolved("u1", reason="operator investigation")
        for i in range(7):
            st.broker.inject_garbage(f"JUNK-{i}".encode(), msg_id="u1")
        assert st.broker.total_count() == 8
        statuses = st.drain(now=1.0, bound=64)
        assert statuses[-1] == "EMPTY"
        assert statuses.count("REJECTED_STALE") == 7
        assert st.broker.total_count() == 0
        st.outbox.enqueue_envelope("fresh", int(st.suite), st.seal(b"fresh"))
        assert st.outbox.publish_pending(st.broker) == ["fresh"]
    finally:
        st.close()


def test_stale_copy_already_in_inbox_is_acked_not_dead_lettered(tmp_path: Path) -> None:
    st = _St(tmp_path)
    try:
        env_v0 = st.seal(b"ORDER-v0")
        st.publish("o1", env_v0)
        st.inbox.admit(env_v0, msg_id="o1")  # v0 admitted; ack/confirm lost
        st.outbox.mark_unresolved("o1", reason="cutover")
        st.outbox.authorize_reissue("o1", int(st.suite), st.seal(b"ORDER-v1"))
        out = st.endpoint.process_next(st.broker, now=1.0)  # the v0 copy
        assert out.status == "REJECTED_STALE"
        assert st.broker.dlq_count() == 0  # no misleading DLQ entry
        assert st.broker.total_count() == 0  # copy acked: payload is in the inbox
        assert out.error is not None and "already in the inbox" in out.error
    finally:
        st.close()


# ---------------------------------------------------------------------------
# Repeated reconcile passes neither amplify duplicates nor starve
# fresh PENDING rows.
# ---------------------------------------------------------------------------


def test_reconcile_relay_is_idempotent_under_repetition(tmp_path: Path) -> None:
    st = _St(tmp_path, broker=UntrustedQueueBroker(max_depth=16))
    try:
        ids = [f"r{i}" for i in range(4)]
        for mid in ids:
            st.outbox.enqueue_envelope(mid, int(st.suite), st.seal(mid.encode()))
        first = st.outbox.reconcile_relay(st.broker)
        assert first == {"published": ids, "recovered": []}
        for _ in range(4):  # consumer down; operator keeps reconciling
            assert st.outbox.reconcile_relay(st.broker) == {"published": [], "recovered": []}
        assert st.broker.total_count() == 4  # at most one copy per PUBLISHED row
        st.outbox.enqueue_envelope("fresh", int(st.suite), st.seal(b"fresh"))
        assert st.outbox.reconcile_relay(st.broker) == {"published": ["fresh"], "recovered": []}
        # An explicit operator override still re-enqueues on demand.
        assert st.outbox.recover_published(st.broker, force=True) == ids + ["fresh"]
        assert st.broker.total_count() == 10
    finally:
        st.close()


def test_recovery_reserves_headroom_for_fresh_publishes(tmp_path: Path) -> None:
    st = _St(tmp_path, broker=UntrustedQueueBroker(max_depth=8))
    try:
        for i in range(6):
            st.outbox.enqueue_envelope(f"h{i}", int(st.suite), st.seal(f"h{i}".encode()))
        assert len(st.outbox.publish_pending(st.broker)) == 6
        # Horizon 0 makes every row eligible; the default reserve (max_depth // 4
        # = 2) must still be kept free for fresh publishes.
        assert st.outbox.recover_published(st.broker, horizon_s=0.0) == []
        assert st.broker.remaining_capacity() == 2
        st.outbox.enqueue_envelope("fresh", int(st.suite), st.seal(b"fresh"))
        assert st.outbox.publish_pending(st.broker) == ["fresh"]
    finally:
        st.close()


# ---------------------------------------------------------------------------
# A failed COMMIT rolls back, so the connection is never stuck.
# ---------------------------------------------------------------------------


def test_commit_failure_rolls_back_and_connection_recovers(tmp_path: Path) -> None:
    conn = sqlite3.connect(str(tmp_path / "fk.sqlite"), isolation_level=None)
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("CREATE TABLE p (id INTEGER PRIMARY KEY)")
        conn.execute(
            "CREATE TABLE c (id INTEGER PRIMARY KEY, "
            "pid INTEGER REFERENCES p(id) DEFERRABLE INITIALLY DEFERRED)"
        )
        # A deferred FK violation fails at COMMIT time, not at the statement.
        with pytest.raises(sqlite3.IntegrityError):
            with qs._begin_immediate(conn):
                conn.execute("INSERT INTO c (id, pid) VALUES (1, 999)")
        assert conn.in_transaction is False
        with qs._begin_immediate(conn):  # the connection is usable again
            conn.execute("INSERT INTO p (id) VALUES (1)")
        row = conn.execute("SELECT COUNT(*) FROM c").fetchone()
        assert row is not None and row[0] == 0  # the failed write never landed
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Cross-thread use of one connection is serialized, and a
# QueueRetryableError from admit() is no longer trusted as proof of non-commit.
# ---------------------------------------------------------------------------


def test_shared_outbox_threads_no_phantom_failures(tmp_path: Path) -> None:
    st = _St(tmp_path)
    try:
        env = st.seal(b"payload-threads")
        errors: list[str] = []
        guard = threading.Lock()

        def worker(k: int) -> None:
            for j in range(100):
                mid = f"t{k}-{j}"
                try:
                    st.outbox.enqueue_envelope(mid, int(st.suite), env)
                except Exception as exc:  # noqa: BLE001 - collect every failure
                    with guard:
                        errors.append(f"{mid}: {type(exc).__name__}: {exc}")

        threads = [threading.Thread(target=worker, args=(k,)) for k in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        assert len(st.outbox.list_records()) == 300
    finally:
        st.close()


def test_shared_inbox_threads_admit_every_envelope(tmp_path: Path) -> None:
    st = _St(tmp_path, with_outbox=False)
    try:
        envs = [st.seal(f"thread-payload-{i}".encode()) for i in range(24)]
        errors: list[str] = []
        guard = threading.Lock()

        def worker(chunk: list[bytes]) -> None:
            for env in chunk:
                try:
                    st.inbox.admit(env, msg_id="thr")
                except Exception as exc:  # noqa: BLE001 - collect every failure
                    with guard:
                        errors.append(f"{type(exc).__name__}: {exc}")

        threads = [threading.Thread(target=worker, args=(envs[k::3],)) for k in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []
        assert st.inbox_rows() == 24
    finally:
        st.close()


def test_retryable_admit_error_with_landed_write_never_dead_letters(tmp_path: Path) -> None:
    st = _St(tmp_path)
    try:

        class LandedThenRetryable:
            """The write commits, then the admitter still reports a transient error."""

            def __init__(self, inner: SqliteInboxAdmitter) -> None:
                self.inner = inner
                self.fired = False

            def admit(
                self, envelope_bytes: bytes, *, msg_id: str | None = None
            ) -> tuple[bytes, EnvelopeInfo]:
                result = self.inner.admit(envelope_bytes, msg_id=msg_id)
                if not self.fired:
                    self.fired = True
                    raise QueueRetryableError("simulated error reported after the write landed")
                return result

            def contains_digest(self, envelope_sha3: str) -> bool:
                return self.inner.contains_digest(envelope_sha3)

        endpoint = QueueEndpoint(
            LandedThenRetryable(st.inbox), st.outbox, max_delivery_attempts=1, defer_base_s=0.0
        )
        env = st.seal(b"payload-landed")
        st.publish("l1", env)
        out = endpoint.process_next(st.broker, now=1.0)
        assert out.status != "DLQ_EXHAUSTED"
        assert out.status == "ADMITTED_UNRESOLVED"
        assert st.broker.dlq_count() == 0
        assert st.broker.total_count() == 1  # retained for the heal redelivery
        out2 = endpoint.process_next(st.broker, now=2.0)
        assert out2.status == "DUPLICATE_SAFE"
        rec = st.outbox.get_record("l1")
        assert rec is not None and rec.status == "CONFIRMED"
    finally:
        st.close()


# ---------------------------------------------------------------------------
# One time base per broker, lease/backoff bounds, and the
# late-ack check uses the time of the ack, not the time of the poll.
# ---------------------------------------------------------------------------


def test_mixed_explicit_and_default_now_rejected() -> None:
    b1 = UntrustedQueueBroker()
    b1.enqueue("m", b"x")
    polled = b1.poll(now=5.0)
    assert polled is not None
    with pytest.raises(QueueTimeBaseError):
        b1.poll()  # default clock after explicit synthetic time
    with pytest.raises(QueueTimeBaseError):
        b1.ack(polled[0])
    assert b1.ack(polled[0], now=6.0) is True  # the consistent base still works

    b2 = UntrustedQueueBroker()
    b2.enqueue("m", b"x")
    assert b2.poll() is not None  # default monotonic clock latched first
    with pytest.raises(QueueTimeBaseError):
        b2.poll(now=5.0)


def test_ack_after_elapsed_lease_is_late_on_default_clock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = {"t": 1000.0}
    monkeypatch.setattr(time, "monotonic", lambda: clock["t"])
    st = _St(tmp_path, broker=UntrustedQueueBroker(lease_s=30.0))
    try:

        class SlowAdmitter:
            """Admission takes longer than the broker lease."""

            def __init__(self, inner: SqliteInboxAdmitter) -> None:
                self.inner = inner

            def admit(
                self, envelope_bytes: bytes, *, msg_id: str | None = None
            ) -> tuple[bytes, EnvelopeInfo]:
                result = self.inner.admit(envelope_bytes, msg_id=msg_id)
                clock["t"] += 45.0
                return result

        endpoint = QueueEndpoint(SlowAdmitter(st.inbox), st.outbox)
        st.publish("s1", st.seal(b"payload-slow"))
        out = endpoint.process_next(st.broker)  # default clock
        assert out.status == "ADMITTED"
        assert out.error is not None and "late" in out.error
        assert st.broker.total_count() == 1  # the late ack did not remove the copy
        out2 = endpoint.process_next(st.broker)
        assert out2.status == "DUPLICATE_SAFE"
        assert st.broker.total_count() == 0
    finally:
        st.close()


def test_lease_and_backoff_bounds_enforced(tmp_path: Path) -> None:
    for bad in (math.inf, math.nan, -1.0, qs.MAX_LEASE_SECONDS * 2):
        with pytest.raises(QueueTimeBaseError):
            UntrustedQueueBroker(lease_s=bad)
    UntrustedQueueBroker(lease_s=0.0)  # degenerate but accepted (existing contract)
    broker = UntrustedQueueBroker()
    broker.enqueue("m", b"x")
    with pytest.raises(QueueTimeBaseError):
        broker.poll(now=1.0, lease_s=math.inf)
    polled = broker.poll(now=1.0)
    assert polled is not None
    for bad_backoff in (math.inf, math.nan):
        with pytest.raises(QueueTimeBaseError):
            broker.defer(polled[0], backoff_s=bad_backoff, now=1.0)
    assert broker.in_flight_count() == 1  # rejected calls mutated nothing
    st = _St(tmp_path, with_outbox=False)
    try:
        with pytest.raises(QueueTimeBaseError):
            QueueEndpoint(st.inbox, defer_cap_s=math.inf)
        with pytest.raises(QueueTimeBaseError):
            QueueEndpoint(st.inbox, defer_base_s=math.nan)
    finally:
        st.close()


def test_backoff_never_overflows_on_long_retention(tmp_path: Path) -> None:
    st = _St(tmp_path, endpoint_kwargs={"defer_base_s": 0.0})
    try:
        env = st.seal(b"payload-long-pending")
        st.outbox.enqueue_envelope("p1", int(st.suite), env)
        st.broker.enqueue("p1", env)  # PENDING window that nobody heals
        statuses = st.drain(now=10.0, bound=1100)
        assert set(statuses) == {"DEFERRED"}
        assert len(statuses) == 1100
    finally:
        st.close()


# ---------------------------------------------------------------------------
# Honest DLQ reporting, replays outside the DLQ,
# bounded histories.
# ---------------------------------------------------------------------------


def test_late_dead_letter_reported_honestly(tmp_path: Path) -> None:
    st = _St(tmp_path, with_outbox=False, broker=UntrustedQueueBroker(lease_s=0.0))
    try:
        st.broker.inject_garbage(b"\x00GARBAGE", msg_id="g1")
        out = st.endpoint.process_next(st.broker, now=1.0)
        assert out.status == "REJECTED_FORMAT"
        assert st.broker.dlq_count() == 0
        assert st.broker.total_count() == 1
        assert out.error is not None and "remains deliverable" in out.error
    finally:
        st.close()


def test_dlq_overflow_drop_reported_honestly(tmp_path: Path) -> None:
    st = _St(tmp_path, with_outbox=False, broker=UntrustedQueueBroker(max_dlq_depth=0))
    try:
        st.broker.inject_garbage(b"\x00GARBAGE", msg_id="g1")
        out = st.endpoint.process_next(st.broker, now=1.0)
        assert out.status == "REJECTED_FORMAT"
        assert st.broker.dlq_dropped == 1
        assert out.error is not None and "DLQ full" in out.error
    finally:
        st.close()


def test_replays_do_not_consume_dlq_capacity(tmp_path: Path) -> None:
    st = _St(tmp_path, with_outbox=False, broker=UntrustedQueueBroker(max_dlq_depth=2))
    try:
        env = st.seal(b"payload-replay")
        st.broker.enqueue("r1", env)
        assert st.endpoint.process_next(st.broker, now=1.0).status == "ADMITTED"
        for _ in range(3):
            st.broker.enqueue("r1", env)
        statuses = st.drain(now=2.0)
        assert statuses == ["REJECTED_REPLAY"] * 3 + ["EMPTY"]
        assert st.broker.dlq_count() == 0
        assert st.broker.total_count() == 0
        st.broker.inject_garbage(b"\x00REAL_POISON", msg_id="poison")
        assert st.endpoint.process_next(st.broker, now=3.0).status == "REJECTED_FORMAT"
        assert st.broker.dlq_count() == 1
        assert st.broker.dlq_dropped == 0
    finally:
        st.close()


def test_broker_and_endpoint_histories_are_bounded(tmp_path: Path) -> None:
    broker = UntrustedQueueBroker(history_limit=3)
    tokens = []
    for i in range(10):
        broker.enqueue(f"m{i}", b"x")
        polled = broker.poll(now=float(i))
        assert polled is not None
        tokens.append(polled[0])
        assert broker.ack(polled[0], now=float(i))
    assert len(broker.acked_tokens) == 3
    assert broker.acked_tokens == tokens[-3:]
    st = _St(tmp_path, with_outbox=False, endpoint_kwargs={"history_limit": 2})
    try:
        for i in range(5):
            st.broker.inject_garbage(b"\x00JUNK", msg_id=f"j{i}")
        st.drain(now=1.0)
        assert len(st.endpoint.rejected) == 2
        assert [r.msg_id for r in st.endpoint.rejected] == ["j3", "j4"]
    finally:
        st.close()


# ---------------------------------------------------------------------------
# Write results come from inside the transaction; the
# outbox validates framing and suite at enqueue.
# ---------------------------------------------------------------------------


def test_write_methods_do_not_reread_after_commit(tmp_path: Path) -> None:
    class ReadsFail(OutboxPublisher):
        fail_reads = False

        def get_record(self, msg_id: str) -> OutboxRecord | None:
            if self.fail_reads:
                raise QueueRetryableError("simulated transient read failure")
            return super().get_record(msg_id)

    st = _St(tmp_path, with_outbox=False)
    ob = ReadsFail(tmp_path / "outbox2.sqlite")
    try:
        env = st.seal(b"payload-txn-14")
        ob.fail_reads = True
        rec = ob.enqueue_envelope("w1", int(st.suite), env)
        assert rec.status == "PENDING" and rec.envelope_sha3 == _digest(env)
        assert ob.publish_pending(st.broker) == ["w1"]
        rec2 = ob.mark_confirmed("w1", envelope_sha3=_digest(env), version=0)
        assert rec2.status == "CONFIRMED"
        ob.enqueue_envelope("w2", int(st.suite), env)
        rec3 = ob.mark_unresolved("w2", reason="probe")
        assert rec3.status == "UNRESOLVED"
        rec4 = ob.authorize_reissue("w2", int(st.suite), st.seal(b"payload-txn-14-v1"))
        assert rec4.status == "PENDING" and rec4.version == 1
    finally:
        ob.close()
        st.close()


def test_enqueue_envelope_validates_framing_and_suite(tmp_path: Path) -> None:
    st = _St(tmp_path)
    try:
        with pytest.raises(EnvelopeFormatError):
            st.outbox.enqueue_envelope("bad-1", int(st.suite), b"NOT_A_PQEV1_ENVELOPE")
        env = st.seal(b"payload-suite")
        with pytest.raises(AdmissionError):
            st.outbox.enqueue_envelope("bad-2", int(SUITE_V1), env)
        assert st.outbox.list_records() == []
        rec = st.outbox.enqueue_envelope("ok", int(st.suite), env)
        assert rec.suite_id == int(inspect_envelope(env).suite.suite_id)
    finally:
        st.close()


# ---------------------------------------------------------------------------
# Gap-matrix row 25 (P3): PENDING-window polls do not consume the attempt budget.
# ---------------------------------------------------------------------------


def test_pending_window_polls_do_not_count_toward_attempts(tmp_path: Path) -> None:
    st = _St(tmp_path, endpoint_kwargs={"max_delivery_attempts": 3, "defer_base_s": 0.0})
    try:
        env = st.seal(b"payload-row25")
        st.outbox.enqueue_envelope("q", int(st.suite), env)
        st.broker.enqueue("q", env)  # relay crashed before the PUBLISHED mark
        assert st.drain(now=500.0, bound=8, step=100.0) == ["DEFERRED"] * 8
        assert st.outbox.reconcile_relay(st.broker)["published"] == ["q"]
        # One genuine transient failure right after the heal must be retried,
        # not dead-lettered because of the eight PENDING-window polls.
        st.inbox.policy = st.policy.retire_suite(st.suite)
        out = st.endpoint.process_next(st.broker, now=9999.0)
        assert out.status == "DEFERRED"
        assert st.broker.dlq_count() == 0
    finally:
        st.close()


# ---------------------------------------------------------------------------
# The demo works under `python -O`, and its cutover
# frame is deferred only because of the policy retirement.
# ---------------------------------------------------------------------------


def test_queue_demo_runs_under_python_O(tmp_path: Path) -> None:
    code = (
        "import json, sys\n"
        "from pqenv.queue_sim import run_adversarial_queue_demo\n"
        "report = run_adversarial_queue_demo(db_dir=sys.argv[1])\n"
        "print(json.dumps(report.to_dict()['invariants_verified']))\n"
        "sys.exit(0 if all(report.invariants_verified.values()) else 3)\n"
    )
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(PROTO_ROOT)
    proc = subprocess.run(
        [sys.executable, "-O", "-c", code, str(tmp_path / "demo_O")],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    invariants = json.loads(proc.stdout.strip().splitlines()[-1])
    assert invariants and all(invariants.values())


def test_demo_cutover_frame_is_admissible_before_retirement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_open = open_envelope
    verdicts: list[str] = []
    unretired = PeerPolicy.default(
        "queue-demo", allowed_suites=(SUITE_V1, SUITE_P384), required_context="queue:orders"
    )

    def spy(data: bytes, **kwargs: Any) -> tuple[bytes, EnvelopeInfo]:
        try:
            return real_open(data, **kwargs)
        except PolicyViolationError:
            if int(inspect_envelope(data).suite.suite_id) == int(SUITE_V1):
                try:
                    real_open(data, **{**kwargs, "policy": unretired})
                    verdicts.append("openable")
                except Exception as exc:  # noqa: BLE001 - record the real cause
                    verdicts.append(type(exc).__name__)
            raise

    monkeypatch.setattr("pqenv.queue_sim.open_envelope", spy)
    report = run_adversarial_queue_demo(db_dir=tmp_path / "demo")
    assert all(report.invariants_verified.values()), report.invariants_verified
    assert verdicts, "the cutover frame never reached open_envelope"
    assert set(verdicts) == {"openable"}, verdicts
