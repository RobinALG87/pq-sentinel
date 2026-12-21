# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the hardened queue simulator (`pqenv/queue_sim.py`).

Covers:
- msg_id squatting / authenticated digest identity
- publish-crash permanent loss + PUBLISHED dead state
- stale reissue / stale ack version fencing
- in-flight lease wedge + late-token rejection + bounded drain
- transient retry, crash-redelivery reconciliation, retry exhaustion
- poison pill containment (format/crypto/relabel/SQLite/foreign exceptions)
- policy retirement at cutover defers instead of dropping
- broker depth quota + bounded DLQ
- workflow footguns (PENDING-only enqueue, validated reissue)
- policy-required inbox, legacy-schema rejection, and preserved baseline controls
- the admit-vs-reissue race (both confirm sites), including post-commit
  TRANSIENT failures: post-admit/replay confirm + re-read retries, fence reads
  on redelivery, and broker-ack failure after race handling never dead-letter
  an already-admitted frame (attempts exhausted, zero DLQ, inbox payload
  preserved, no false CONFIRMED, heal on recovery via exact redelivery)
- a single enforced queue time base (mixing rejected with QueueTimeBaseError)
- the PENDING publish-crash window never dead-letters healthy frames
  (reconcile_relay heals it)
- a non-replay AdmissionError is never DUPLICATE_SAFE/CONFIRMED (with a typed
  replay positive control)
- broker/outbox msg_id canonicalization and sanitized outcome labels
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable

import pytest

from pqenv.envelope import EnvelopeInfo, inspect_envelope, seal_envelope
from pqenv.errors import (
    AdmissionError,
    EnvelopeFormatError,
    PolicyViolationError,
)
from pqenv.keys import generate_encryption_keypair, generate_signing_keypair
from pqenv.policy import PeerPolicy
from pqenv.queue_sim import (
    DeliveryToken,
    OutboxPublisher,
    OutboxRecord,
    QueueEndpoint,
    QueueRetryableError,
    QueueTimeBaseError,
    ReplayAdmissionError,
    SqliteInboxAdmitter,
    UntrustedQueueBroker,
    _canonical_msg_id,
    _sanitize_msg_label,
    run_adversarial_queue_demo,
)
from pqenv.suites import SuiteId

SUITE_P384 = SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384
SUITE_V1 = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
CONTEXT = "queue:sim"


def _digest(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def _policy(*suites: SuiteId) -> PeerPolicy:
    allowed = tuple(suites) if suites else (SUITE_P384,)
    return PeerPolicy.default("sim-queue", allowed_suites=allowed, required_context=CONTEXT)


class _Stack:
    """Synthetic keys + broker + outbox + inbox + endpoint for one test."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        suite: SuiteId = SUITE_P384,
        policy: PeerPolicy | None = None,
        with_outbox: bool = True,
        broker: UntrustedQueueBroker | None = None,
        outbox: OutboxPublisher | None = None,
        endpoint_kwargs: dict[str, Any] | None = None,
    ) -> None:
        self.suite = suite
        self.sender = generate_signing_keypair(suite)
        self.recip = generate_encryption_keypair(suite)
        self.policy = policy if policy is not None else _policy(suite)
        self.broker = broker if broker is not None else UntrustedQueueBroker()
        self.outbox = outbox if outbox is not None else OutboxPublisher(tmp_path / "outbox.sqlite")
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

    def seal(self, payload: bytes, *, policy: PeerPolicy | None = None) -> bytes:
        return seal_envelope(
            payload,
            sender=self.sender,
            recipient=self.recip.public,
            context=CONTEXT,
            policy=policy if policy is not None else self.policy,
        )

    def publish(self, msg_id: str, envelope: bytes) -> OutboxRecord:
        rec = self.outbox.enqueue_envelope(msg_id, int(self.suite), envelope)
        assert self.outbox.publish_pending(self.broker) == [msg_id]
        return rec

    def drain(self, *, now: float, bound: int = 32, step: float = 0.0) -> list[str]:
        """Bounded drain loop (never `while total_count() > 0`)."""
        statuses: list[str] = []
        t = now
        for _ in range(bound):
            out = self.endpoint.process_next(self.broker, now=t)
            statuses.append(out.status)
            if out.status == "EMPTY":
                break
            t += step
        return statuses

    def close(self) -> None:
        self.inbox.close()
        self.outbox.close()


class _FlakyOutbox(OutboxPublisher):
    """Deterministic transient-failure injector for outbox reads/confirms.

    Used by the admit-vs-reissue transient-failure regressions: `get_record` failures are driven by
    a call-count predicate (call `reset_counts()` after setup so parity-based
    plans are exact — fence reads are odd calls, post-admit/replay re-reads are
    even calls); `mark_confirmed` failures by a boolean flag. Both raise the
    typed QueueRetryableError, exactly like a real SQLite lock/busy failure
    mapped by _sql_errors_typed.
    """

    def __init__(self, path: Path) -> None:
        super().__init__(path)
        self.get_record_calls = 0
        self.get_record_fail: Callable[[int], bool] = lambda n: False
        self.fail_mark_confirmed = False

    def reset_counts(self) -> None:
        self.get_record_calls = 0

    def get_record(self, msg_id: str) -> OutboxRecord | None:
        self.get_record_calls += 1
        if self.get_record_fail(self.get_record_calls):
            raise QueueRetryableError(
                f"simulated transient outbox read failure (call {self.get_record_calls})"
            )
        return super().get_record(msg_id)

    def mark_confirmed(
        self,
        msg_id: str,
        *,
        envelope_sha3: str,
        version: int,
        note: str = "admitted",
    ) -> OutboxRecord:
        if self.fail_mark_confirmed:
            raise QueueRetryableError("simulated transient outbox confirm failure")
        return super().mark_confirmed(
            msg_id, envelope_sha3=envelope_sha3, version=version, note=note
        )


# ---------------------------------------------------------------------------
# F-1 (P1) — authenticated identity: dedup on envelope digest, never broker msg_id
# ---------------------------------------------------------------------------


def test_dedup_identity_is_envelope_digest_not_msg_id(tmp_path: Path) -> None:
    """F-1: broker msg_id is an untrusted label; dedup keys on the full envelope digest."""
    st = _Stack(tmp_path, with_outbox=False)
    try:
        env = st.seal(b"payload-1")
        st.broker.enqueue("label-a", env)
        out1 = st.endpoint.process_next(st.broker, now=1.0)
        assert out1.status == "ADMITTED"
        # Broker relabels the SAME bytes under a different msg_id: still a duplicate.
        st.broker.enqueue("label-b", env)
        out2 = st.endpoint.process_next(st.broker, now=2.0)
        assert out2.status == "REJECTED_REPLAY"
        assert len(st.endpoint.admitted) == 1
        # Re-seal of the same plaintext (new envelope digest) is a NEW message (authenticated identity:
        # PQEV1 is ciphertext-scoped; reissue with a new digest is allowed).
        env2 = st.seal(b"payload-1")
        assert _digest(env2) != _digest(env)
        st.broker.enqueue("label-a", env2)
        out3 = st.endpoint.process_next(st.broker, now=3.0)
        assert out3.status == "ADMITTED"
        assert len(st.endpoint.admitted) == 2
    finally:
        st.close()


def test_msgid_squatting_rejected_with_outbox(tmp_path: Path) -> None:
    """F-1 (P1) full scenario: broker squats envelope E5 under msg_id 'msg-3'."""
    st = _Stack(tmp_path)
    try:
        env3 = st.seal(b"payload-3")
        env5 = st.seal(b"payload-5")
        st.outbox.enqueue_envelope("msg-3", int(st.suite), env3)
        st.outbox.enqueue_envelope("msg-5", int(st.suite), env5)
        assert st.outbox.publish_pending(st.broker) == ["msg-3", "msg-5"]
        # Attack: re-inject E5 labelled as msg-3 with high priority (squatting).
        st.broker.enqueue("msg-3", env5, priority=10)
        # Attack variant (F-1b): relabel to an unknown msg_id — must not raise KeyError.
        st.broker.enqueue("msg-99", env5, priority=10)
        statuses = st.drain(now=10.0)
        assert "REJECTED_STALE" in statuses
        assert "REJECTED_UNKNOWN" in statuses
        # No false admission, no payload/identity confusion, no false confirmation.
        admitted = {mid: pt for mid, pt, _ in st.endpoint.admitted}
        assert admitted == {"msg-3": b"payload-3", "msg-5": b"payload-5"}
        rec3 = st.outbox.get_record("msg-3")
        rec5 = st.outbox.get_record("msg-5")
        assert rec3 is not None and rec3.status == "CONFIRMED"
        assert rec3.envelope_sha3 == _digest(env3)
        assert rec5 is not None and rec5.status == "CONFIRMED"
        assert rec5.envelope_sha3 == _digest(env5)
    finally:
        st.close()


def test_inbox_header_hash_conflict_rejected(tmp_path: Path) -> None:
    """D3 defense-in-depth: same authenticated header with different bytes is refused."""
    st = _Stack(tmp_path, with_outbox=False)
    try:
        env2 = st.seal(b"payload-2")
        info2 = inspect_envelope(env2)
        # Plant a conflicting row directly: env2's header_hash under a foreign digest.
        conn = sqlite3.connect(str(tmp_path / "inbox.sqlite"), isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO inbox_seen_hashes "
                "(envelope_sha3, header_hash, suite_id, msg_id_label, admitted_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    "f" * 64,
                    info2.header_hash.hex(),
                    int(info2.suite.suite_id),
                    None,
                    "2026-01-01T00:00:00+00:00",
                ),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()
        with pytest.raises(AdmissionError, match="Header-hash conflict"):
            st.inbox.admit(env2, msg_id="label-2")
    finally:
        st.close()


# ---------------------------------------------------------------------------
# F-2 (P1) — publish crash windows: no silent loss, PUBLISHED is not a dead state
# ---------------------------------------------------------------------------


def test_publish_crash_window_no_loss(tmp_path: Path) -> None:
    """F-2 (P1): crash after broker enqueue but before the PUBLISHED mark."""
    st = _Stack(tmp_path)
    try:
        env = st.seal(b"payload-crash")
        st.outbox.enqueue_envelope("msg-1", int(st.suite), env)
        # Simulate the crash window manually: enqueue to the broker, then "crash"
        # before mark-PUBLISHED (the row stays PENDING).
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "PENDING"
        st.broker.enqueue("msg-1", env)
        # Relay restarts: publish_pending re-reads the PENDING row, re-enqueues
        # (duplicate in broker) and marks PUBLISHED with digest/version precondition.
        assert st.outbox.publish_pending(st.broker) == ["msg-1"]
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "PUBLISHED"
        statuses = st.drain(now=10.0)
        # First copy admitted + auto-confirmed; the redelivery is a safe duplicate.
        assert statuses.count("ADMITTED") == 1
        assert "DUPLICATE_SAFE" in statuses
        assert len(st.endpoint.admitted) == 1
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "CONFIRMED"
    finally:
        st.close()


def test_recover_published_after_broker_loss(tmp_path: Path) -> None:
    """F-2 (P1): PUBLISHED is no longer a dead state — startup recovery re-enqueues."""
    st = _Stack(tmp_path)
    try:
        env = st.seal(b"payload-recover")
        st.outbox.enqueue_envelope("msg-1", int(st.suite), env)
        assert st.outbox.publish_pending(st.broker) == ["msg-1"]
        # Broker crashes (in-memory state lost); the DB still says PUBLISHED.
        fresh_broker = UntrustedQueueBroker()
        assert st.outbox.publish_pending(fresh_broker) == []  # nothing PENDING
        assert st.outbox.recover_published(fresh_broker) == ["msg-1"]
        st.broker = fresh_broker
        statuses = st.drain(now=10.0)
        assert "ADMITTED" in statuses
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "CONFIRMED"
    finally:
        st.close()


# ---------------------------------------------------------------------------
# F-3 (P1) — version fencing: stale reissue copy and stale ack never win
# ---------------------------------------------------------------------------


def test_stale_reissue_copy_fenced(tmp_path: Path) -> None:
    """F-3 (P1) S1: reissue supersedes the published copy; the stale copy never wins."""
    st = _Stack(tmp_path)
    try:
        env_v0 = st.seal(b"ORDER-100")
        st.outbox.enqueue_envelope("msg-1", int(st.suite), env_v0)
        assert st.outbox.publish_pending(st.broker) == ["msg-1"]
        # Operator marks UNRESOLVED then reissues a corrected envelope (new digest).
        st.outbox.mark_unresolved("msg-1", reason="correction")
        env_v1 = st.seal(b"ORDER-200")
        rec = st.outbox.authorize_reissue("msg-1", int(st.suite), env_v1)
        assert rec.version == 1 and rec.reissue_count == 1 and rec.status == "PENDING"
        assert rec.envelope_sha3 == _digest(env_v1) != _digest(env_v0)
        assert st.outbox.publish_pending(st.broker) == ["msg-1"]
        statuses = st.drain(now=10.0)
        # Stale v0 copy: digest mismatch -> REJECTED_STALE, dead-lettered, never admitted.
        assert "REJECTED_STALE" in statuses
        admitted = [pt for _, pt, _ in st.endpoint.admitted]
        assert admitted == [b"ORDER-200"]
        rec_final = st.outbox.get_record("msg-1")
        assert rec_final is not None and rec_final.status == "CONFIRMED" and rec_final.version == 1
        assert rec_final.envelope_sha3 == _digest(env_v1)
    finally:
        st.close()


def test_stale_ack_and_confirm_fencing(tmp_path: Path) -> None:
    """F-3 (P1) S2: stale digest/version/status confirmations always fail closed."""
    st = _Stack(tmp_path)
    try:
        env_v0 = st.seal(b"payload-v0")
        st.outbox.enqueue_envelope("msg-1", int(st.suite), env_v0)
        d0 = _digest(env_v0)
        # Reissue directly from PENDING (allowed), bumping the version fence.
        env_v1 = st.seal(b"payload-v1")
        rec = st.outbox.authorize_reissue("msg-1", int(st.suite), env_v1)
        assert rec.status == "PENDING" and rec.version == 1
        d1 = _digest(env_v1)
        # Stale ack (old digest/version) must not confirm the undelivered reissue.
        with pytest.raises(AdmissionError):
            st.outbox.mark_confirmed("msg-1", envelope_sha3=d0, version=0)
        with pytest.raises(AdmissionError):
            st.outbox.mark_confirmed("msg-1", envelope_sha3=d1, version=0)
        # Correct digest/version but wrong status (PENDING, not PUBLISHED) fails too.
        with pytest.raises(AdmissionError):
            st.outbox.mark_confirmed("msg-1", envelope_sha3=d1, version=1)
        rec_pending = st.outbox.get_record("msg-1")
        assert rec_pending is not None and rec_pending.status == "PENDING"
        # Unknown msg_id -> typed AdmissionError, never KeyError.
        with pytest.raises(AdmissionError):
            st.outbox.mark_confirmed("nope", envelope_sha3=d1, version=1)
        # Publish; reissue from PUBLISHED is refused (must mark UNRESOLVED first).
        assert st.outbox.publish_pending(st.broker) == ["msg-1"]
        with pytest.raises(AdmissionError):
            st.outbox.authorize_reissue("msg-1", int(st.suite), st.seal(b"payload-v2"))
        # Deliver + auto-confirm with the current digest/version.
        statuses = st.drain(now=10.0)
        assert "ADMITTED" in statuses
        rec_final = st.outbox.get_record("msg-1")
        assert rec_final is not None and rec_final.status == "CONFIRMED" and rec_final.version == 1
        # Idempotent same-digest re-confirmation is allowed...
        rec2 = st.outbox.mark_confirmed("msg-1", envelope_sha3=d1, version=1)
        assert rec2.status == "CONFIRMED"
        # ...but a different digest on a CONFIRMED row fails closed.
        with pytest.raises(AdmissionError):
            st.outbox.mark_confirmed("msg-1", envelope_sha3=d0, version=0)
        # Reissue from CONFIRMED is refused.
        with pytest.raises(AdmissionError, match="CONFIRMED"):
            st.outbox.authorize_reissue("msg-1", int(st.suite), st.seal(b"payload-v2"))
        # CONFIRMED rows cannot be retroactively marked UNRESOLVED.
        with pytest.raises(AdmissionError):
            st.outbox.mark_unresolved("msg-1", reason="late")
    finally:
        st.close()


# ---------------------------------------------------------------------------
# F-4 (P2) — lease expiry, late-token rejection, bounded drain
# ---------------------------------------------------------------------------


def test_lease_expiry_reclaims_wedged_message(tmp_path: Path) -> None:
    """F-4 (P2): in-flight lease expiry + late-token rejection (no permanent wedge)."""
    broker = UntrustedQueueBroker(lease_s=30.0)
    broker.enqueue("msg-1", b"frame")
    polled = broker.poll(now=0.0)
    assert polled is not None
    token1, _ = polled
    # Consumer crashes without ack/defer: invisible while the lease lives.
    assert broker.poll(now=10.0) is None
    assert broker.poll(now=29.0) is None
    # Late ack after lease expiry (before any re-poll): rejected, item released.
    assert broker.ack(token1, now=31.0) is False
    assert broker.in_flight_count() == 0
    assert broker.total_count() == 1
    # Re-poll issues a fresh token with the attempt counter incremented.
    polled2 = broker.poll(now=31.0)
    assert polled2 is not None
    token2, _ = polled2
    assert token2.token_id != token1.token_id
    assert token2.delivery_attempt == 2
    # The stale token can never ack/defer the re-polled item.
    assert broker.ack(token1, now=32.0) is False
    assert broker.defer(token1, now=32.0) is False
    assert broker.ack(token2, now=32.0) is True
    assert broker.total_count() == 0


def test_bounded_drain_loop_terminates(tmp_path: Path) -> None:
    """F-4 (P2): the reference drain pattern is bounded and terminates (no hang)."""
    st = _Stack(tmp_path, with_outbox=False, broker=UntrustedQueueBroker(lease_s=30.0))
    try:
        env = st.seal(b"payload")
        st.broker.enqueue("msg-1", env)
        # Consumer crashes mid-processing: raw poll without ack (in-flight wedge).
        polled = st.broker.poll(now=0.0)
        assert polled is not None
        # Bounded drain at t=1 exits via EMPTY (lease still live) — no infinite loop.
        statuses = st.drain(now=1.0, bound=8)
        assert statuses == ["EMPTY"]
        # After lease expiry the message is reclaimed and processed.
        statuses2 = st.drain(now=100.0, bound=8)
        assert "ADMITTED" in statuses2
        assert len(st.endpoint.admitted) == 1
    finally:
        st.close()


# ---------------------------------------------------------------------------
# F-5/F-7 (P2) — transient retry, crash-redelivery reconciliation, exhaustion
# ---------------------------------------------------------------------------


def test_transient_policy_failure_defers_then_succeeds(tmp_path: Path) -> None:
    """F-5/F-7 (P2): policy retirement defers with backoff, never destroys the message."""
    st = _Stack(tmp_path, endpoint_kwargs={"defer_base_s": 1.0, "defer_cap_s": 10.0})
    try:
        env = st.seal(b"payload-policy")
        st.publish("msg-1", env)
        # Retire the suite while the frame is in flight (cutover stand-in).
        st.inbox.policy = st.policy.retire_suite(st.suite)
        out1 = st.endpoint.process_next(st.broker, now=0.0)
        assert out1.status == "DEFERRED"
        assert len(st.broker.deferred_tokens) == 1
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "PUBLISHED"  # not lost, not confirmed
        # Operator restores a working policy (test stand-in for reprovisioning).
        st.inbox.policy = st.policy
        out2 = st.endpoint.process_next(st.broker, now=2.0)  # 1s backoff elapsed
        assert out2.status == "ADMITTED"
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "CONFIRMED"
    finally:
        st.close()


def test_transient_sqlite_lock_maps_to_typed_retryable(tmp_path: Path) -> None:
    """F-6 (P2): DB lock contention never escapes as raw sqlite3.OperationalError."""
    st = _Stack(tmp_path, endpoint_kwargs={"defer_base_s": 0.05})
    try:
        env = st.seal(b"payload-lock")
        st.publish("msg-1", env)
        # Shorten the inbox busy timeout so the test stays fast (test-only tuning).
        st.inbox._conn.execute("PRAGMA busy_timeout=250")
        blocker = sqlite3.connect(str(tmp_path / "inbox.sqlite"), isolation_level=None)
        try:
            blocker.execute("BEGIN IMMEDIATE")
            out = st.endpoint.process_next(st.broker, now=0.0)
            assert out.status == "DEFERRED"
            assert "transient" in (out.error or "")
            # The item is neither acked nor destroyed — it was deferred.
            assert st.broker.total_count() == 1
        finally:
            blocker.execute("ROLLBACK")
            blocker.close()
        out2 = st.endpoint.process_next(st.broker, now=1.0)
        assert out2.status == "ADMITTED"
    finally:
        st.close()


def test_retry_exhaustion_dead_letters(tmp_path: Path) -> None:
    """F-5 (P2): bounded attempts — transient failures end in the DLQ, never a wedge."""
    st = _Stack(
        tmp_path,
        endpoint_kwargs={"max_delivery_attempts": 3, "defer_base_s": 0.01},
    )
    try:
        env = st.seal(b"payload-doomed")
        st.publish("msg-1", env)
        st.inbox.policy = st.policy.retire_suite(st.suite)  # stays broken for this test
        statuses = st.drain(now=0.0, bound=16, step=0.02)
        assert statuses == ["DEFERRED", "DEFERRED", "DLQ_EXHAUSTED", "EMPTY"]
        assert st.broker.total_count() == 0
        assert st.broker.dlq_count() == 1
        # Never falsely confirmed; the durable row still says PUBLISHED.
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "PUBLISHED"
    finally:
        st.close()


def test_crash_redelivery_autoconfirms(tmp_path: Path) -> None:
    """F-5 crash window (P2): inbox-commit/ack crash heals via dedup + auto-confirm."""
    st = _Stack(tmp_path)
    try:
        env = st.seal(b"payload-crash-ack")
        st.publish("msg-1", env)
        # Simulate: inbox commit succeeded, consumer crashed before broker ack/confirm.
        plaintext, _info = st.inbox.admit(env, msg_id="msg-1")
        assert plaintext == b"payload-crash-ack"
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "PUBLISHED"  # the desync window
        # Redelivery: dedup rejects, but the digest matches the current row, so the
        # endpoint auto-confirms (idempotent) and acks. No false confirmation.
        out = st.endpoint.process_next(st.broker, now=10.0)
        assert out.status == "DUPLICATE_SAFE"
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "CONFIRMED"
        assert len(st.endpoint.admitted) == 0  # no double admission
        assert st.broker.total_count() == 0
    finally:
        st.close()


# ---------------------------------------------------------------------------
# F-6 (P2) — poison pill containment at the consumer edge
# ---------------------------------------------------------------------------


def test_poison_pill_contained(tmp_path: Path) -> None:
    """F-6 (P2): malformed/tamper/foreign-exception frames never crash the consumer."""
    st = _Stack(
        tmp_path,
        with_outbox=False,
        endpoint_kwargs={"max_delivery_attempts": 2, "defer_base_s": 0.01},
    )
    try:
        # Malformed garbage -> REJECTED_FORMAT + dead-letter, no exception escapes.
        st.broker.inject_garbage(b"\x00\xffNOT_AN_ENVELOPE", msg_id="garbage-1", priority=10)
        out = st.endpoint.process_next(st.broker, now=0.0)
        assert out.status == "REJECTED_FORMAT"
        assert out.plaintext is None
        # Tampered ciphertext -> REJECTED_CRYPTO + dead-letter.
        env = st.seal(b"payload-tamper")
        st.broker.enqueue("msg-t", env)
        assert st.broker.inject_tamper_byte(100, msg_id="msg-t")
        out = st.endpoint.process_next(st.broker, now=1.0)
        assert out.status == "REJECTED_CRYPTO"
        assert out.plaintext is None

        # Unexpected exception type from the admitter is contained at the edge
        # (catch Exception, not BaseException) and bounded by the attempt limit.
        class _BoomAdmitter:
            def admit(
                self, envelope_bytes: bytes, *, msg_id: str | None = None
            ) -> tuple[bytes, EnvelopeInfo]:
                raise RuntimeError("boom")

        boom_endpoint = QueueEndpoint(
            _BoomAdmitter(), None, max_delivery_attempts=2, defer_base_s=0.01
        )
        st.broker.enqueue("msg-boom", b"whatever")
        out = boom_endpoint.process_next(st.broker, now=2.0)
        assert out.status == "DEFERRED"
        out = boom_endpoint.process_next(st.broker, now=3.0)
        assert out.status == "DLQ_EXHAUSTED"
        assert st.broker.total_count() == 0
    finally:
        st.close()


# ---------------------------------------------------------------------------
# F-8 (P3) — broker depth quota + bounded DLQ
# ---------------------------------------------------------------------------


def test_broker_depth_quota_blocks_publish_without_loss(tmp_path: Path) -> None:
    """F-8 (P3): depth quota applies backpressure; publish never falsely marks PUBLISHED."""
    broker = UntrustedQueueBroker(max_depth=2)
    broker.enqueue("blocker-1", b"x")
    broker.enqueue("blocker-2", b"x")
    with pytest.raises(AdmissionError):
        broker.enqueue("blocker-3", b"x")
    st = _Stack(tmp_path, broker=broker)
    try:
        env = st.seal(b"payload-quota")
        st.outbox.enqueue_envelope("msg-1", int(st.suite), env)
        # Broker full: the relay leaves the row PENDING — no false PUBLISHED, no loss.
        assert st.outbox.publish_pending(broker) == []
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "PENDING"
        # Free space, then the relay publishes.
        for _ in range(2):
            polled = broker.poll(now=0.0)
            assert polled is not None
            assert broker.ack(polled[0], now=0.0)
        assert st.outbox.publish_pending(broker) == ["msg-1"]
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "PUBLISHED"
    finally:
        st.close()


def test_dlq_bound(tmp_path: Path) -> None:
    """F-8 (P3): the DLQ is bounded; overflow is counted, the queue still drains."""
    broker = UntrustedQueueBroker(max_dlq_depth=2)
    for i in range(3):
        broker.enqueue(f"m{i}", b"x")
    results: list[bool] = []
    for _ in range(3):
        polled = broker.poll(now=0.0)
        assert polled is not None
        token, _ = polled
        results.append(broker.dead_letter(token, reason="poison", now=0.0))
    assert results == [True, True, False]
    assert broker.dlq_count() == 2
    assert broker.dlq_dropped == 1
    assert broker.total_count() == 0


# ---------------------------------------------------------------------------
# F-10 (P3) + D1 + schema rejection — footguns, policy requirement, legacy DBs
# ---------------------------------------------------------------------------


def test_enqueue_status_restricted_and_reissue_validation(tmp_path: Path) -> None:
    """F-10 (P3): PENDING-only enqueue; reissue validates framing, suite, and digest."""
    st = _Stack(tmp_path)
    try:
        env = st.seal(b"payload")
        with pytest.raises(AdmissionError):
            st.outbox.enqueue_envelope("msg-x", int(st.suite), env, status="CONFIRMED")
        with pytest.raises(AdmissionError):
            st.outbox.enqueue_envelope("msg-x", int(st.suite), env, status="PUBLISHED")
        st.outbox.enqueue_envelope("msg-1", int(st.suite), env)
        # Reissue with malformed bytes -> typed EnvelopeFormatError.
        with pytest.raises(EnvelopeFormatError):
            st.outbox.authorize_reissue("msg-1", int(st.suite), b"GARBAGE")
        # Reissue with a suite mismatch -> AdmissionError.
        sender_v1 = generate_signing_keypair(SUITE_V1)
        recip_v1 = generate_encryption_keypair(SUITE_V1)
        env_v1 = seal_envelope(
            b"payload",
            sender=sender_v1,
            recipient=recip_v1.public,
            context=CONTEXT,
            policy=_policy(SUITE_P384, SUITE_V1),
        )
        with pytest.raises(AdmissionError):
            st.outbox.authorize_reissue("msg-1", int(SUITE_P384), env_v1)
        # Reissue with identical bytes (digest unchanged) -> AdmissionError.
        with pytest.raises(AdmissionError):
            st.outbox.authorize_reissue("msg-1", int(st.suite), env)
        # mark_unresolved on an unknown msg_id -> AdmissionError (not KeyError).
        with pytest.raises(AdmissionError):
            st.outbox.mark_unresolved("nope")
    finally:
        st.close()


def test_policy_required_and_legacy_schema_rejected(tmp_path: Path) -> None:
    """D1/req-6/req-7: explicit PeerPolicy mandatory; legacy DB schemas rejected."""
    sender = generate_signing_keypair(SUITE_P384)
    recip = generate_encryption_keypair(SUITE_P384)
    # policy=None raises PolicyViolationError (fail-closed) at construction...
    with pytest.raises(PolicyViolationError):
        SqliteInboxAdmitter(
            tmp_path / "inbox.sqlite",
            recipient=recip,
            sender=sender.public,
            policy=None,
            expected_context=CONTEXT,
        )
    # ...and at assignment.
    stack_dir = tmp_path / "stack"
    stack_dir.mkdir()
    st = _Stack(stack_dir, with_outbox=False)
    try:
        with pytest.raises(PolicyViolationError):
            st.inbox.policy = None
        # The inbox always passes its policy to open_envelope.
        env = st.seal(b"payload")
        st.inbox.policy = st.policy.retire_suite(st.suite)
        with pytest.raises(PolicyViolationError):
            st.inbox.admit(env, msg_id="label")
    finally:
        st.close()
    # Legacy outbox layout (pre-hardening columns, no schema meta) is rejected.
    legacy_outbox = tmp_path / "legacy_outbox.sqlite"
    conn = sqlite3.connect(str(legacy_outbox))
    conn.execute(
        "CREATE TABLE outbox (msg_id TEXT PRIMARY KEY, suite_id INTEGER NOT NULL, "
        "envelope_bytes BLOB NOT NULL, status TEXT NOT NULL, "
        "reissue_count INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', "
        "updated_at TEXT NOT NULL)"
    )
    conn.commit()
    conn.close()
    with pytest.raises(AdmissionError):
        OutboxPublisher(legacy_outbox)
    # Legacy inbox layout (msg_id dedup table) is rejected, never silently migrated.
    legacy_inbox = tmp_path / "legacy_inbox.sqlite"
    conn = sqlite3.connect(str(legacy_inbox))
    conn.execute(
        "CREATE TABLE inbox_seen_hashes (envelope_sha3 TEXT PRIMARY KEY, "
        "header_hash TEXT NOT NULL, msg_id TEXT, suite_id INTEGER NOT NULL, "
        "admitted_at TEXT NOT NULL)"
    )
    conn.execute(
        "CREATE TABLE inbox_seen_msg_ids (msg_id TEXT PRIMARY KEY, "
        "envelope_sha3 TEXT NOT NULL, admitted_at TEXT NOT NULL)"
    )
    conn.commit()
    conn.close()
    with pytest.raises(AdmissionError):
        SqliteInboxAdmitter(
            legacy_inbox,
            recipient=recip,
            sender=sender.public,
            policy=_policy(),
            expected_context=CONTEXT,
        )


# ---------------------------------------------------------------------------
# Demo integration contract (server.py / cli.py / existing tests depend on it)
# ---------------------------------------------------------------------------


def test_demo_report_contract_preserved(tmp_path: Path) -> None:
    """run_adversarial_queue_demo + QueueDemoReport.to_dict keep their contract."""
    report = run_adversarial_queue_demo(db_dir=tmp_path / "demo")
    data = report.to_dict()
    assert set(data.keys()) == {
        "admitted_msg_ids",
        "rejected_outcomes",
        "deferred_preserved_msg_id",
        "cutover_reissued_msg_id",
        "cutover_reissue_count",
        "invariants_verified",
    }
    assert all(report.invariants_verified.values()), report.invariants_verified
    assert set(report.admitted_msg_ids) == {"msg-1", "msg-2", "msg-cutover"}
    assert len(report.admitted_msg_ids) == 3
    assert report.cutover_reissue_count == 1
    assert data["deferred_preserved_msg_id"] == "msg-1"
    # The db_dir=None (tempdir) path used by server.py/cli.py also works.
    report2 = run_adversarial_queue_demo()
    assert all(report2.invariants_verified.values()), report2.invariants_verified


# ---------------------------------------------------------------------------
# Preserved controls (C-1, C-4, C-5) — secure behavior that must not regress
# ---------------------------------------------------------------------------


def test_preserve_non_cumulative_defer_and_ack(tmp_path: Path) -> None:
    """C-1: deferring msg-1 then acking msg-2 never skips msg-1."""
    st = _Stack(tmp_path, with_outbox=False)
    try:
        st.broker.enqueue("msg-1", st.seal(b"payload-1"))
        st.broker.enqueue("msg-2", st.seal(b"payload-2"))
        polled = st.broker.poll(now=0.0)
        assert polled is not None
        tok1, _ = polled
        assert tok1.msg_id == "msg-1"
        assert st.broker.defer(tok1, backoff_s=5.0, now=0.0)
        out2 = st.endpoint.process_next(st.broker, now=1.0)
        assert out2.status == "ADMITTED" and out2.msg_id == "msg-2"
        assert "msg-1" in st.broker.list_msg_ids()
        out1 = st.endpoint.process_next(st.broker, now=6.0)
        assert out1.status == "ADMITTED" and out1.msg_id == "msg-1"
    finally:
        st.close()


def test_preserve_reorder_exactly_once(tmp_path: Path) -> None:
    """C-5: broker reordering still delivers each message exactly once."""
    st = _Stack(tmp_path, with_outbox=False)
    try:
        for i in (1, 2, 3):
            st.broker.enqueue(f"msg-{i}", st.seal(f"payload-{i}".encode()))
        st.broker.reorder_pending()
        statuses = st.drain(now=10.0)
        assert statuses.count("ADMITTED") == 3
        assert len(st.endpoint.admitted) == 3
        payloads = sorted(pt for _, pt, _ in st.endpoint.admitted)
        assert payloads == [b"payload-1", b"payload-2", b"payload-3"]
    finally:
        st.close()


def test_preserve_forged_token_rejected(tmp_path: Path) -> None:
    """C-4: forged/stale tokens never ack or defer another message."""
    broker = UntrustedQueueBroker()
    broker.enqueue("msg-1", b"x")
    polled = broker.poll(now=0.0)
    assert polled is not None
    token, _ = polled
    forged = DeliveryToken(
        token_id="forged", msg_id="msg-1", delivery_attempt=1, enqueued_seq=1
    )
    assert broker.ack(forged, now=1.0) is False
    assert broker.defer(forged, now=1.0) is False
    assert broker.total_count() == 1
    assert broker.ack(token, now=1.0) is True
    assert broker.total_count() == 0


# ---------------------------------------------------------------------------
# Broker msg_id canonicalization + label hygiene
# ---------------------------------------------------------------------------


def test_broker_msg_id_canonicalized_at_enqueue(tmp_path: Path) -> None:
    """broker.enqueue bounds/canonicalizes msg_id (1-128, no controls)."""
    broker = UntrustedQueueBroker()
    # Valid ids accepted; surrounding whitespace canonicalized away.
    assert broker.enqueue("  msg-1  ", b"x") == 1
    assert broker.list_msg_ids() == ["msg-1"]
    assert broker.enqueue("A" * 128, b"x") == 2  # boundary: exactly 128 allowed
    # Empty / overlong / control / bidi / ZWSP / separator ids rejected (typed).
    nasty_ids = [
        "",
        "   ",
        "A" * 129,
        "A" * 100_000,
        "id\x00ctrl",
        "id\x1fctrl",
        "id\x7fdel",
        "id\x80c1",
        "id\x85c1",
        "id\x9fc1",
        "id\u202ebidi",
        "id\u202abidi",
        "id\u2066bidi",
        "id\u2069bidi",
        "id\u200bzwsp",
        "id\u200czwsp",
        "id\u200dzwsp",
        "id\ufeffbom",
        "id\u2028linesep",
        "id\u2029parsep",
        "id\nnewline",
        "id\rtab\t",
    ]
    for nid in nasty_ids:
        with pytest.raises(AdmissionError):
            broker.enqueue(nid, b"x")
    assert broker.total_count() == 2  # only the two valid items exist
    # Non-str msg_id is rejected with the same typed error.
    with pytest.raises(AdmissionError):
        broker.enqueue(123, b"x")  # type: ignore[arg-type]
    # Adversarial injection hooks go through the same boundary.
    with pytest.raises(AdmissionError):
        broker.inject_garbage(b"GARBAGE", msg_id="msg-1\u202e\u200b\x85\u2028EVIL")


def test_outbox_msg_id_bounded_at_enqueue(tmp_path: Path) -> None:
    """The outbox msg_id PRIMARY KEY gets the same canonical bound."""
    st = _Stack(tmp_path)
    try:
        env = st.seal(b"payload")
        for bad in ("A" * 100_000, "A" * 129, "", "   ", "id\x00\u202e\n\r\t" + "B" * 200):
            with pytest.raises(AdmissionError):
                st.outbox.enqueue_envelope(bad, int(st.suite), env)
        # Valid id accepted and stored in canonical form (whitespace stripped).
        rec = st.outbox.enqueue_envelope("  ok-1  ", int(st.suite), env)
        assert rec.msg_id == "ok-1"
        rec2 = st.outbox.get_record("ok-1")
        assert rec2 is not None and rec2.msg_id == "ok-1"
        # The relay publishes the canonical id so broker/outbox lookups agree.
        assert st.outbox.publish_pending(st.broker) == ["ok-1"]
        assert st.broker.list_msg_ids() == ["ok-1"]
    finally:
        st.close()


def test_sanitized_labels_in_outcomes_and_reports(tmp_path: Path) -> None:
    """Sanitizer strips C1/bidi/ZWSP/separators; outcomes stay clean."""
    nasty = "msg-1\u202e\u200b\x85\u2028EVIL"
    cleaned = _sanitize_msg_label(nasty)
    assert cleaned is not None
    assert cleaned == "msg-1EVIL"
    for ch in ("\u202e", "\u200b", "\x85", "\u2028", "\x00", "\x7f"):
        assert ch not in cleaned
    # Overlong/empty labels are dropped (None), never truncate-merged.
    assert _sanitize_msg_label("A" * 129) is None
    assert _sanitize_msg_label("") is None
    assert _sanitize_msg_label(None) is None
    # _canonical_msg_id agrees with the sanitizer on clean ids.
    assert _canonical_msg_id("  msg-1  ") == "msg-1"
    with pytest.raises(AdmissionError):
        _canonical_msg_id(nasty)

    # End-to-end: a whitespace-padded (otherwise valid) id flows into the
    # outcome and the admitted list only in canonical/sanitized form.
    st = _Stack(tmp_path, with_outbox=False)
    try:
        st.broker.enqueue("  pad-1  ", st.seal(b"payload-pad"))
        out = st.endpoint.process_next(st.broker, now=1.0)
        assert out.status == "ADMITTED"
        assert out.msg_id == "pad-1"
        assert st.endpoint.admitted[0][0] == "pad-1"
        # No control/format character can appear in any outcome label.
        for outcome in st.endpoint.rejected + st.endpoint.deferred + st.endpoint.duplicates:
            assert outcome.msg_id == outcome.msg_id.strip()
            assert all(ord(c) >= 32 and ord(c) != 127 for c in outcome.msg_id)
    finally:
        st.close()


# ---------------------------------------------------------------------------
# Single enforced queue time base (monotonic scale)
# ---------------------------------------------------------------------------


def test_wall_clock_now_rejected_with_typed_error(tmp_path: Path) -> None:
    """Wall/monotonic mixing is rejected, never wedged."""
    wall = time.time()  # ~1.8e9 — wall-clock epoch seconds
    assert wall >= 1_000_000_000.0  # test precondition on any post-2001 host
    broker = UntrustedQueueBroker(lease_s=30.0)
    broker.enqueue("m", b"data")
    # Poll with a wall-clock now is rejected at the boundary...
    with pytest.raises(QueueTimeBaseError):
        broker.poll(now=wall)
    # ...and so are ack/defer/dead_letter with a wall-clock now.
    polled = broker.poll(now=1000.0)
    assert polled is not None
    token, _ = polled
    with pytest.raises(QueueTimeBaseError):
        broker.ack(token, now=wall)
    with pytest.raises(QueueTimeBaseError):
        broker.defer(token, backoff_s=5.0, now=wall)
    with pytest.raises(QueueTimeBaseError):
        broker.dead_letter(token, reason="x", now=wall)
    # Non-finite and negative values are rejected on the same base rule.
    with pytest.raises(QueueTimeBaseError):
        broker.poll(now=float("nan"))
    with pytest.raises(QueueTimeBaseError):
        broker.poll(now=float("inf"))
    with pytest.raises(QueueTimeBaseError):
        broker.poll(now=-1.0)
    # The rejected calls mutated nothing: the item is still leased and
    # reclaimable on the consistent monotonic base (no wedge created).
    assert broker.in_flight_count() == 1
    reclaimed = broker.poll(now=1000.0 + 31.0)
    assert reclaimed is not None
    assert reclaimed[0].token_id != token.token_id
    # QueueTimeBaseError stays catchable as AdmissionError (pqenv hierarchy).
    assert issubclass(QueueTimeBaseError, AdmissionError)


def test_process_next_rejects_wall_clock_now(tmp_path: Path) -> None:
    """process_next fails fast and typed; the frame stays deliverable."""
    st = _Stack(tmp_path, with_outbox=False)
    try:
        st.broker.enqueue("msg-1", st.seal(b"payload-tb"))
        with pytest.raises(QueueTimeBaseError):
            st.endpoint.process_next(st.broker, now=time.time())
        # Nothing was polled/acked/dead-lettered by the rejected call.
        assert st.broker.total_count() == 1
        assert st.broker.dlq_count() == 0
        # The frame is still delivered on the consistent monotonic base.
        out = st.endpoint.process_next(st.broker, now=10.0)
        assert out.status == "ADMITTED"
    finally:
        st.close()


def test_consistent_time_base_controls_held(tmp_path: Path) -> None:
    """Control: consistent monotonic base keeps lease semantics."""
    broker = UntrustedQueueBroker(lease_s=30.0)
    broker.enqueue("m", b"data")
    polled = broker.poll(now=1000.0)
    assert polled is not None
    token1, _ = polled
    assert broker.poll(now=1029.0) is None  # inside lease: no double delivery
    reclaimed = broker.poll(now=1031.0)  # expired lease reclaimed, new token
    assert reclaimed is not None and reclaimed[0].token_id != token1.token_id
    assert broker.ack(token1, now=1031.0) is False  # late token rejected
    # Defer on the consistent base becomes visible exactly after the backoff.
    broker2 = UntrustedQueueBroker(lease_s=30.0)
    broker2.enqueue("m", b"data")
    p = broker2.poll(now=2000.0)
    assert p is not None
    assert broker2.defer(p[0], backoff_s=5.0, now=2000.0) is True
    assert broker2.poll(now=2004.0) is None
    assert broker2.poll(now=2005.0) is not None


# ---------------------------------------------------------------------------
# Typed replay dedup vs other AdmissionError
# ---------------------------------------------------------------------------


def test_non_replay_admission_error_never_confirms(tmp_path: Path) -> None:
    """A non-replay AdmissionError is never DUPLICATE_SAFE/CONFIRMED.

    Real reachability via SqliteInboxAdmitter needs a SHA3-256 header-hash
    collision — UNVERIFIED (honest label); the stub admitter pins
    the process_next classification code path itself.
    """

    class ConflictAdmitter:
        def admit(
            self, envelope_bytes: bytes, *, msg_id: str | None = None
        ) -> tuple[bytes, EnvelopeInfo]:
            raise AdmissionError(
                "Header-hash conflict: same authenticated header with different envelope bytes"
            )

    st = _Stack(tmp_path)
    try:
        # With an outbox attached: never dedup, never confirm.
        endpoint = QueueEndpoint(
            ConflictAdmitter(), st.outbox, max_delivery_attempts=2, defer_base_s=0.0
        )
        env = st.seal(b"payload-replay")
        st.outbox.enqueue_envelope("conf", int(st.suite), env)
        assert st.outbox.publish_pending(st.broker) == ["conf"]
        out = endpoint.process_next(st.broker, now=900.0)
        assert out.status == "REJECTED_ADMISSION"
        rec = st.outbox.get_record("conf")
        assert rec is not None and rec.status == "PUBLISHED"  # never CONFIRMED
        assert [e.reason for e in st.broker.dead_letters] == ["REJECTED_ADMISSION"]
        assert len(endpoint.duplicates) == 0
    finally:
        st.close()

    # Without an outbox: still not mislabeled as a replay.
    nooutbox_dir = tmp_path / "nooutbox"
    nooutbox_dir.mkdir()
    st2 = _Stack(nooutbox_dir, with_outbox=False)
    try:
        endpoint2 = QueueEndpoint(ConflictAdmitter(), None, max_delivery_attempts=2, defer_base_s=0.0)
        st2.broker.enqueue("conf", st2.seal(b"payload-replay-nooutbox"))
        out2 = endpoint2.process_next(st2.broker, now=901.0)
        assert out2.status == "REJECTED_ADMISSION"
        assert len(endpoint2.duplicates) == 0
    finally:
        st2.close()


def test_exact_replay_typed_dedup_still_autoconfirms(tmp_path: Path) -> None:
    """Positive control: exact redelivery still dedups via the typed path."""
    st = _Stack(tmp_path)
    try:
        env = st.seal(b"payload-replay-typed")
        st.publish("msg-1", env)
        # Simulate the F-5 crash window: inbox commit succeeded, consumer
        # crashed before broker ack/confirm.
        plaintext, _info = st.inbox.admit(env, msg_id="msg-1")
        assert plaintext == b"payload-replay-typed"
        # The real inbox raises the TYPED subclass on exact redelivery...
        with pytest.raises(ReplayAdmissionError):
            st.inbox.admit(env, msg_id="msg-1")
        # ...which remains catchable as AdmissionError (backward compatible).
        with pytest.raises(AdmissionError):
            st.inbox.admit(env, msg_id="msg-1")
        assert issubclass(ReplayAdmissionError, AdmissionError)
        # Redelivery heals through the dedup path: DUPLICATE_SAFE + auto-confirm.
        out = st.endpoint.process_next(st.broker, now=10.0)
        assert out.status == "DUPLICATE_SAFE"
        rec = st.outbox.get_record("msg-1")
        assert rec is not None and rec.status == "CONFIRMED"
        assert len(st.endpoint.admitted) == 0  # no double admission
    finally:
        st.close()


# ---------------------------------------------------------------------------
# PENDING publish-crash window never dead-letters healthy frames
# ---------------------------------------------------------------------------


def test_pending_crash_window_never_dead_letters_healthy_frame(tmp_path: Path) -> None:
    """PENDING-window defers never exhaust attempts into the DLQ."""
    st = _Stack(
        tmp_path,
        endpoint_kwargs={"max_delivery_attempts": 3, "defer_base_s": 0.0},
    )
    try:
        env = st.seal(b"payload-pending")
        st.outbox.enqueue_envelope("q4m", int(st.suite), env)
        # Crash window: broker copy exists, row still PENDING (the relay crashed
        # between broker.enqueue and the PUBLISHED mark).
        st.broker.enqueue("q4m", env)
        rec = st.outbox.get_record("q4m")
        assert rec is not None and rec.status == "PENDING"
        # Far more polls than max_delivery_attempts=3: still never dead-lettered.
        statuses = st.drain(now=500.0, bound=8, step=100.0)
        assert statuses == ["DEFERRED"] * 8
        assert "DLQ_EXHAUSTED" not in statuses
        assert st.broker.dlq_count() == 0
        assert st.broker.total_count() == 1  # frame still deliverable, not destroyed
        rec = st.outbox.get_record("q4m")
        assert rec is not None and rec.status == "PENDING"
        # Safe recovery: one operator relay pass heals the window.
        result = st.outbox.reconcile_relay(st.broker)
        assert result == {"published": ["q4m"], "recovered": []}
        rec = st.outbox.get_record("q4m")
        assert rec is not None and rec.status == "PUBLISHED"
        out = st.endpoint.process_next(st.broker, now=9999.0)
        assert out.status == "ADMITTED"
        rec = st.outbox.get_record("q4m")
        assert rec is not None and rec.status == "CONFIRMED"
        # The re-relayed duplicate copy dedups safely (no double admission).
        out2 = st.endpoint.process_next(st.broker, now=10000.0)
        assert out2.status == "DUPLICATE_SAFE"
        assert len(st.endpoint.admitted) == 1
        assert st.endpoint.process_next(st.broker, now=10001.0).status == "EMPTY"
    finally:
        st.close()


# ---------------------------------------------------------------------------
# Admit-vs-reissue race: never dead-letter/double-admit
# ---------------------------------------------------------------------------


def test_admit_vs_reissue_race_never_dead_letters_admitted_frame(tmp_path: Path) -> None:
    """Deterministic two-connection admit-vs-reissue interleaving.

    The operator connection reissues the row from INSIDE admit() — exactly
    between inbox-commit and outbox-confirm (a deterministic hook, no threads).
    """
    st = _Stack(tmp_path)
    outbox_b = OutboxPublisher(tmp_path / "outbox.sqlite")  # second connection
    try:
        env_v0 = st.seal(b"ORDER-100-stale")
        st.outbox.enqueue_envelope("order-1", int(st.suite), env_v0)
        assert st.outbox.publish_pending(st.broker) == ["order-1"]

        class HookAdmitter:
            """Wraps the real inbox; fires the operator reissue inside admit()."""

            def __init__(self, inner: SqliteInboxAdmitter) -> None:
                self.inner = inner
                self.fired = False

            def admit(
                self, envelope_bytes: bytes, *, msg_id: str | None = None
            ) -> tuple[bytes, EnvelopeInfo]:
                pt, info = self.inner.admit(envelope_bytes, msg_id=msg_id)
                if not self.fired:
                    self.fired = True
                    outbox_b.mark_unresolved("order-1", reason="cutover")
                    env_v1 = st.seal(b"ORDER-200-corrected")
                    outbox_b.authorize_reissue("order-1", int(st.suite), env_v1)
                return pt, info

        endpoint = QueueEndpoint(HookAdmitter(st.inbox), st.outbox)
        out = endpoint.process_next(st.broker, now=1000.0)

        # The payload WAS admitted to the inbox (a fact in both code versions).
        assert len(endpoint.admitted) == 1
        assert endpoint.admitted[0][1] == b"ORDER-100-stale"
        # Race invariants:
        assert out.status == "ADMITTED_UNRESOLVED"  # honest, not REJECTED_STALE
        assert st.broker.dlq_count() == 0  # admitted frame never dead-lettered
        assert all(e.reason != "REJECTED_STALE" for e in st.broker.dead_letters)
        assert st.broker.total_count() == 0  # processed copy acked, not wedged
        rec = st.outbox.get_record("order-1")
        assert rec is not None and rec.status == "UNRESOLVED"  # operator-visible
        assert "race" in rec.note
        # Follow-through: publish_pending must NOT auto-relay the UNRESOLVED
        # row — no automatic double-admit of the reissued envelope.
        assert st.outbox.publish_pending(st.broker) == []
        out2 = endpoint.process_next(st.broker, now=1001.0)
        assert out2.status == "EMPTY"
        assert len(endpoint.admitted) == 1  # still exactly one admission
        count = st.inbox._conn.execute("SELECT COUNT(*) FROM inbox_seen_hashes").fetchone()
        assert count is not None and count[0] == 1  # inbox holds only the v0 payload
    finally:
        st.close()
        outbox_b.close()


def test_redelivery_vs_reissue_race_marks_duplicate_unresolved(tmp_path: Path) -> None:
    """Site B: redelivery of an admitted frame racing a reissue.

    Crash-after-inbox-commit window (F-5) intersecting an operator reissue:
    the row changes between the pre-admit fence and the dedup re-read.
    """
    st = _Stack(tmp_path)
    outbox_b = OutboxPublisher(tmp_path / "outbox.sqlite")
    try:
        env_v0 = st.seal(b"ORDER-100-stale")
        st.outbox.enqueue_envelope("order-1", int(st.suite), env_v0)
        assert st.outbox.publish_pending(st.broker) == ["order-1"]
        # Earlier delivery admitted the payload, then crashed before ack/confirm.
        plaintext, _info = st.inbox.admit(env_v0, msg_id="order-1")
        assert plaintext == b"ORDER-100-stale"

        class RaceBeforeAdmit:
            """Fires the operator reissue BEFORE the inner admit raises dedup."""

            def __init__(self, inner: SqliteInboxAdmitter) -> None:
                self.inner = inner
                self.fired = False

            def admit(
                self, envelope_bytes: bytes, *, msg_id: str | None = None
            ) -> tuple[bytes, EnvelopeInfo]:
                if not self.fired:
                    self.fired = True
                    outbox_b.mark_unresolved("order-1", reason="cutover")
                    env_v1 = st.seal(b"ORDER-200-corrected")
                    outbox_b.authorize_reissue("order-1", int(st.suite), env_v1)
                return self.inner.admit(envelope_bytes, msg_id=msg_id)

        endpoint = QueueEndpoint(RaceBeforeAdmit(st.inbox), st.outbox)
        out = endpoint.process_next(st.broker, now=1000.0)
        # The frame was already admitted (inbox holds v0); the row moved to v1.
        assert out.status == "DUPLICATE_UNRESOLVED"
        assert st.broker.dlq_count() == 0  # never dead-lettered
        assert st.broker.total_count() == 0  # processed copy acked
        rec = st.outbox.get_record("order-1")
        assert rec is not None and rec.status == "UNRESOLVED"
        # No automatic re-relay/double-admit of the reissued envelope.
        assert st.outbox.publish_pending(st.broker) == []
        assert endpoint.process_next(st.broker, now=1001.0).status == "EMPTY"
        assert len(endpoint.admitted) == 0  # this delivery never re-admitted
        count = st.inbox._conn.execute("SELECT COUNT(*) FROM inbox_seen_hashes").fetchone()
        assert count is not None and count[0] == 1
    finally:
        st.close()
        outbox_b.close()


# ---------------------------------------------------------------------------
# Admit-vs-reissue race, continued: transient failures AFTER inbox commit
# must never dead-letter an already-admitted frame. Each test exhausts
# max_delivery_attempts and proves: zero DLQ, inbox payload preserved, no false
# CONFIRMED, outcomes not appended as permanent rejections, and exact
# redelivery confirms once storage recovers.
# ---------------------------------------------------------------------------


def _inbox_row_count(st: _Stack) -> int:
    row = st.inbox._conn.execute("SELECT COUNT(*) FROM inbox_seen_hashes").fetchone()
    assert row is not None
    return int(row[0])


def test_post_admit_confirm_transient_never_dlq(tmp_path: Path) -> None:
    """Site A confirm transient (fresh frame) -> redeliveries hit site B confirm."""
    flaky = _FlakyOutbox(tmp_path / "outbox.sqlite")
    st = _Stack(
        tmp_path,
        outbox=flaky,
        endpoint_kwargs={"max_delivery_attempts": 2, "defer_base_s": 0.0},
    )
    try:
        env = st.seal(b"payload-S1")
        st.outbox.enqueue_envelope("s1m", int(st.suite), env)
        assert st.outbox.publish_pending(st.broker) == ["s1m"]
        flaky.reset_counts()
        flaky.fail_mark_confirmed = True
        # 6 deliveries >> max_delivery_attempts=2: attempts are exhausted.
        statuses = st.drain(now=1000.0, bound=6, step=1.0)
        assert statuses[0] == "ADMITTED_UNRESOLVED"  # site A: admit committed, confirm failed
        assert set(statuses[1:]) == {"DUPLICATE_UNRESOLVED"}  # site B on redeliveries
        assert st.broker.dlq_count() == 0  # ZERO dead-letters despite exhaustion
        assert st.broker.total_count() == 1  # broker copy retained, not destroyed
        assert len(st.endpoint.admitted) == 1  # exactly one admission
        assert st.endpoint.admitted[0][1] == b"payload-S1"  # payload preserved
        assert all(r.msg_id != "s1m" for r in st.endpoint.rejected)  # not permanent
        flaky.fail_mark_confirmed = False
        rec = st.outbox.get_record("s1m")
        assert rec is not None and rec.status == "PUBLISHED"  # no false CONFIRMED
        assert _inbox_row_count(st) == 1
        # Recovery: exact redelivery must be able to confirm (no loss window).
        out = st.endpoint.process_next(st.broker, now=2000.0)
        assert out.status == "DUPLICATE_SAFE"
        rec = st.outbox.get_record("s1m")
        assert rec is not None and rec.status == "CONFIRMED"
        assert st.endpoint.process_next(st.broker, now=2001.0).status == "EMPTY"
        assert len(st.endpoint.admitted) == 1  # still no double admission
    finally:
        st.close()


def test_post_admit_reread_transient_never_dlq(tmp_path: Path) -> None:
    """Site A re-read transient (fresh frame) -> redeliveries hit site B re-read."""
    flaky = _FlakyOutbox(tmp_path / "outbox.sqlite")
    st = _Stack(
        tmp_path,
        outbox=flaky,
        endpoint_kwargs={"max_delivery_attempts": 2, "defer_base_s": 0.0},
    )
    try:
        env = st.seal(b"payload-S2")
        st.outbox.enqueue_envelope("s2m", int(st.suite), env)
        assert st.outbox.publish_pending(st.broker) == ["s2m"]
        flaky.reset_counts()
        # fence reads are odd calls, post-admit/replay re-reads are even calls
        flaky.get_record_fail = lambda n: n % 2 == 0
        statuses = st.drain(now=1000.0, bound=6, step=1.0)
        assert statuses[0] == "ADMITTED_UNRESOLVED"  # site A re-read failed post-admit
        assert set(statuses[1:]) == {"DUPLICATE_UNRESOLVED"}  # site B re-read failures
        assert st.broker.dlq_count() == 0
        assert st.broker.total_count() == 1
        assert len(st.endpoint.admitted) == 1
        assert all(r.msg_id != "s2m" for r in st.endpoint.rejected)
        flaky.get_record_fail = lambda n: False
        rec = st.outbox.get_record("s2m")
        assert rec is not None and rec.status == "PUBLISHED"
        assert _inbox_row_count(st) == 1
        out = st.endpoint.process_next(st.broker, now=2000.0)
        assert out.status == "DUPLICATE_SAFE"
        rec = st.outbox.get_record("s2m")
        assert rec is not None and rec.status == "CONFIRMED"
        assert len(st.endpoint.admitted) == 1
    finally:
        st.close()


def test_replay_path_confirm_transient_never_dlq(tmp_path: Path) -> None:
    """Site B confirm transient with crash-window setup (payload already in inbox)."""
    flaky = _FlakyOutbox(tmp_path / "outbox.sqlite")
    st = _Stack(
        tmp_path,
        outbox=flaky,
        endpoint_kwargs={"max_delivery_attempts": 2, "defer_base_s": 0.0},
    )
    try:
        env = st.seal(b"payload-S3")
        st.outbox.enqueue_envelope("s3m", int(st.suite), env)
        assert st.outbox.publish_pending(st.broker) == ["s3m"]
        # Crash window: an earlier delivery committed the payload to the inbox.
        plaintext, _info = st.inbox.admit(env, msg_id="s3m")
        assert plaintext == b"payload-S3"
        flaky.reset_counts()
        flaky.fail_mark_confirmed = True
        statuses = st.drain(now=1000.0, bound=6, step=1.0)
        assert set(statuses) == {"DUPLICATE_UNRESOLVED"}  # site B confirm every time
        assert st.broker.dlq_count() == 0
        assert st.broker.total_count() == 1
        assert len(st.endpoint.admitted) == 0  # this endpoint never re-admitted
        assert all(r.msg_id != "s3m" for r in st.endpoint.rejected)
        flaky.fail_mark_confirmed = False
        rec = st.outbox.get_record("s3m")
        assert rec is not None and rec.status == "PUBLISHED"  # no false CONFIRMED
        assert _inbox_row_count(st) == 1
        out = st.endpoint.process_next(st.broker, now=2000.0)
        assert out.status == "DUPLICATE_SAFE"
        rec = st.outbox.get_record("s3m")
        assert rec is not None and rec.status == "CONFIRMED"
    finally:
        st.close()


def test_replay_path_reread_transient_never_dlq(tmp_path: Path) -> None:
    """Site B re-read transient with crash-window setup."""
    flaky = _FlakyOutbox(tmp_path / "outbox.sqlite")
    st = _Stack(
        tmp_path,
        outbox=flaky,
        endpoint_kwargs={"max_delivery_attempts": 2, "defer_base_s": 0.0},
    )
    try:
        env = st.seal(b"payload-S4")
        st.outbox.enqueue_envelope("s4m", int(st.suite), env)
        assert st.outbox.publish_pending(st.broker) == ["s4m"]
        st.inbox.admit(env, msg_id="s4m")  # crash window: payload already in inbox
        flaky.reset_counts()
        flaky.get_record_fail = lambda n: n % 2 == 0  # fence=odd OK, replay re-read=even FAIL
        statuses = st.drain(now=1000.0, bound=6, step=1.0)
        assert set(statuses) == {"DUPLICATE_UNRESOLVED"}
        assert st.broker.dlq_count() == 0
        assert st.broker.total_count() == 1
        assert len(st.endpoint.admitted) == 0
        assert all(r.msg_id != "s4m" for r in st.endpoint.rejected)
        flaky.get_record_fail = lambda n: False
        rec = st.outbox.get_record("s4m")
        assert rec is not None and rec.status == "PUBLISHED"
        assert _inbox_row_count(st) == 1
        out = st.endpoint.process_next(st.broker, now=2000.0)
        assert out.status == "DUPLICATE_SAFE"
        rec = st.outbox.get_record("s4m")
        assert rec is not None and rec.status == "CONFIRMED"
    finally:
        st.close()


def test_fence_read_transient_never_dlq_on_redelivery(tmp_path: Path) -> None:
    """Fence read transient on redelivery of an earlier-admitted frame."""
    flaky = _FlakyOutbox(tmp_path / "outbox.sqlite")
    st = _Stack(
        tmp_path,
        outbox=flaky,
        endpoint_kwargs={"max_delivery_attempts": 2, "defer_base_s": 0.0},
    )
    try:
        env = st.seal(b"payload-S5")
        st.outbox.enqueue_envelope("s5m", int(st.suite), env)
        assert st.outbox.publish_pending(st.broker) == ["s5m"]
        st.inbox.admit(env, msg_id="s5m")  # earlier admission; redelivery follows
        flaky.reset_counts()
        flaky.get_record_fail = lambda n: True  # every fence read fails
        statuses = st.drain(now=1000.0, bound=6, step=1.0)
        assert set(statuses) == {"DEFERRED"}  # retained; admission state unknown
        assert st.broker.dlq_count() == 0
        assert st.broker.total_count() == 1
        assert len(st.endpoint.admitted) == 0
        assert all(r.msg_id != "s5m" for r in st.endpoint.rejected)
        flaky.get_record_fail = lambda n: False
        rec = st.outbox.get_record("s5m")
        assert rec is not None and rec.status == "PUBLISHED"
        assert _inbox_row_count(st) == 1
        out = st.endpoint.process_next(st.broker, now=2000.0)
        assert out.status == "DUPLICATE_SAFE"
        rec = st.outbox.get_record("s5m")
        assert rec is not None and rec.status == "CONFIRMED"
    finally:
        st.close()


def test_unresolved_row_fence_retains_redelivery_after_ack_failure(tmp_path: Path) -> None:
    """Ack-failure inspection: lease_s=0 makes every token late, so the ack inside
    _unresolved_after_admission fails and the already-admitted copy is redelivered;
    the UNRESOLVED-row fence branch must retain it — never permanent, never DLQ."""
    broker = UntrustedQueueBroker(lease_s=0.0)
    st = _Stack(tmp_path, broker=broker)
    outbox_b = OutboxPublisher(tmp_path / "outbox.sqlite")
    try:
        env_v0 = st.seal(b"ORDER-100-stale")
        st.outbox.enqueue_envelope("order-1", int(st.suite), env_v0)
        assert st.outbox.publish_pending(st.broker) == ["order-1"]

        class HookAdmitter:
            def __init__(self, inner: SqliteInboxAdmitter) -> None:
                self.inner = inner
                self.fired = False

            def admit(
                self, envelope_bytes: bytes, *, msg_id: str | None = None
            ) -> tuple[bytes, EnvelopeInfo]:
                pt, info = self.inner.admit(envelope_bytes, msg_id=msg_id)
                if not self.fired:
                    self.fired = True
                    outbox_b.mark_unresolved("order-1", reason="cutover")
                    env_v1 = st.seal(b"ORDER-200-corrected")
                    outbox_b.authorize_reissue("order-1", int(st.suite), env_v1)
                return pt, info

        endpoint = QueueEndpoint(HookAdmitter(st.inbox), st.outbox)
        out1 = endpoint.process_next(st.broker, now=1000.0)
        assert out1.status == "ADMITTED_UNRESOLVED"  # race handling preserved
        assert "ack returned False" in (out1.error or "")  # ack failure surfaced
        assert len(endpoint.admitted) == 1  # payload admitted to the inbox
        assert st.broker.total_count() == 1  # ack failed -> copy still deliverable
        rec = st.outbox.get_record("order-1")
        assert rec is not None and rec.status == "UNRESOLVED"
        # Redeliveries hit the UNRESOLVED-row fence retention branch.
        statuses = [
            endpoint.process_next(st.broker, now=2000.0 + i).status for i in range(4)
        ]
        assert set(statuses) == {"DEFERRED"}
        assert st.broker.dlq_count() == 0  # zero dead-letters
        assert all(r.msg_id != "order-1" for r in endpoint.rejected)  # never permanent
        assert _inbox_row_count(st) == 1  # payload preserved, no double-admit
        assert len(endpoint.admitted) == 1
        rec = st.outbox.get_record("order-1")
        assert rec is not None and rec.status == "UNRESOLVED"  # no false CONFIRMED
    finally:
        st.close()
        outbox_b.close()
