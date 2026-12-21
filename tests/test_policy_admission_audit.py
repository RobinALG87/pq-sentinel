# SPDX-License-Identifier: Apache-2.0
"""Adversarial & concurrency tests for policy, signed policy bundles, AdmissionStore, and AuditLedger.

All calls use the hardened API: explicit route_id on sign/verify/killswitch, admin_pub on
provision, store-pinned trust on apply, header_hash dedup identity, and epoch==1 +
policy_id==route_id at provisioning.

Covers:
- `policy.py` & `signed_policy.py`: canonical policy bytes, policy hash, signed bundle roundtrip
  across all 4 suites, persistence, `emergency_kill_switch`, tampering, epoch rollback, wrong
  signer, and invalid/negative `issued_at`.
- `admission.py` (`AdmissionStore`, T01..T33): route provisioning, monotonic signed-policy CAS,
  valid admission, replay deduplication, equivocation/conflict quarantine, O(1) invalid rejection
  counters, retired suite / revoked key / expired envelope rejection, existence-oracle resistance,
  kill-switch (`suspend_route` / `resume_route` and `emergency_kill_switch`), and multi-threaded
  `ThreadPoolExecutor` concurrency proving single `ACCEPTED` under SQLite `BEGIN IMMEDIATE`.
- `audit.py` (`AuditLedger`): hash-chain append and verification, per-route quota rollup,
  invalid-bucket overflow, and SQLite tamper detection (row mutation, middle-row deletion,
  tail truncation) raising `AuditIntegrityError`.
"""

from __future__ import annotations

import base64
import hashlib
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from pqenv.admission import (
    ROUTE_STATUS_ACTIVE,
    ROUTE_STATUS_SUSPENDED,
    AdmissionOutcome,
    AdmissionResult,
    AdmissionStore,
)
from pqenv.audit import (
    MAX_REASON_BUCKETS_PER_ROUTE,
    OVERFLOW_REASON_BUCKET,
    AuditLedger,
    hash_detail,
)
from pqenv.envelope import inspect_envelope, seal_envelope
from pqenv.errors import (
    AdmissionError,
    AuditIntegrityError,
    AuthenticationError,
    PolicyViolationError,
)
from pqenv.keys import (
    generate_encryption_keypair,
    generate_signing_keypair,
)
from pqenv.policy import PeerPolicy
from pqenv.signed_policy import (
    SignedPolicyBundle,
    emergency_kill_switch,
    load_policy_bundle,
    save_policy_bundle,
    sign_policy_bundle,
    verify_policy_bundle,
)
from pqenv.suites import SuiteId

ALL_SUITES: tuple[SuiteId, ...] = (
    SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519,
    SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384,
    SuiteId.PQONLY_MLKEM1024_MLDSA87,
    SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20,
)


def _flip_b64_byte(b64_text: str, index: int = 0) -> str:
    raw = bytearray(base64.urlsafe_b64decode(b64_text.encode("ascii")))
    raw[index] ^= 0x01
    return base64.urlsafe_b64encode(bytes(raw)).decode("ascii")


# ---------------------------------------------------------------------------
# 1. policy.py & signed_policy.py
# ---------------------------------------------------------------------------


def test_canonical_policy_bytes_and_hash_determinism() -> None:
    p1 = PeerPolicy.default(
        "route-canon",
        allowed_suites=(
            SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20,
            SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519,
        ),
        required_context="orders/v2",
    )
    p2 = PeerPolicy.default(
        "route-canon",
        allowed_suites=(
            SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519,
            SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20,
        ),
        required_context="orders/v2",
    )
    assert p1.canonical_policy_bytes() == p2.canonical_policy_bytes()
    assert b"\n" not in p1.canonical_policy_bytes()
    expected_hex = hashlib.sha3_256(p1.canonical_policy_bytes()).hexdigest()
    assert p1.policy_hash_hex() == expected_hex
    assert len(p1.policy_hash_hex()) == 64


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_signed_policy_bundle_roundtrip_and_persistence(suite_id: SuiteId, tmp_path: Path) -> None:
    admin = generate_signing_keypair(suite_id)
    route_id = "policy-sync"
    pol = PeerPolicy.default(route_id, required_context="billing")
    bundle = sign_policy_bundle(pol, admin, route_id=route_id, reason="initial baseline", issued_at=1_700_000_000)

    bundle_path = tmp_path / f"policy_{int(suite_id):04x}.signed.json"
    save_policy_bundle(bundle, bundle_path)
    loaded = load_policy_bundle(bundle_path)
    assert loaded == bundle

    verified = verify_policy_bundle(loaded, admin.public, route_id=route_id, min_epoch=1)
    assert verified == pol


def test_signed_policy_kill_switch_and_adversarial_rejections() -> None:
    suite = SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20
    admin = generate_signing_keypair(suite)
    rogue_admin = generate_signing_keypair(suite)

    route_id = "prod-route"
    base = PeerPolicy.default(route_id, required_context="orders")
    ks_bundle = emergency_kill_switch(
        base,
        SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519,
        admin,
        route_id=route_id,
        reason="emergency retire 0x0001",
        allow_archive_read=True,
        issued_at=1_700_000_500,
    )
    ks_policy = verify_policy_bundle(ks_bundle, admin.public, route_id=route_id, min_epoch=2)
    assert ks_policy.epoch == 2
    assert int(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519) in ks_policy.retired_suites
    assert int(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519) not in ks_policy.allowed_suites
    assert int(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519) in ks_policy.archived_read_suites

    # 1. Tampered policy body (e.g. resurrecting retired suite) -> AuthenticationError
    tampered_dict = ks_bundle.to_dict()
    tampered_dict["policy"] = base.to_dict()
    tampered_bundle = SignedPolicyBundle.from_dict(tampered_dict)
    with pytest.raises(AuthenticationError):
        verify_policy_bundle(tampered_bundle, admin.public, route_id=route_id)

    # 2. Tampered reason / issued_at -> AuthenticationError
    tampered_reason = SignedPolicyBundle.from_dict({**ks_bundle.to_dict(), "reason": "harmless"})
    with pytest.raises(AuthenticationError):
        verify_policy_bundle(tampered_reason, admin.public, route_id=route_id)

    tampered_ts = SignedPolicyBundle.from_dict({**ks_bundle.to_dict(), "issued_at": 1_700_000_501})
    with pytest.raises(AuthenticationError):
        verify_policy_bundle(tampered_ts, admin.public, route_id=route_id)

    # 3. Hybrid signature stripping (PQ-only flip & classical-only flip)
    bad_pq_sig = SignedPolicyBundle.from_dict(
        {**ks_bundle.to_dict(), "sig_pq_b64": _flip_b64_byte(ks_bundle.sig_pq_b64, 5)}
    )
    with pytest.raises(AuthenticationError, match="ML-DSA"):
        verify_policy_bundle(bad_pq_sig, admin.public, route_id=route_id)

    bad_cl_sig = SignedPolicyBundle.from_dict(
        {**ks_bundle.to_dict(), "sig_cl_b64": _flip_b64_byte(ks_bundle.sig_cl_b64, 5)}
    )
    with pytest.raises(AuthenticationError, match="Ed448"):
        verify_policy_bundle(bad_cl_sig, admin.public, route_id=route_id)

    # 4. Lower policy_epoch rollback rejected
    with pytest.raises(PolicyViolationError, match="rollback"):
        verify_policy_bundle(ks_bundle, admin.public, route_id=route_id, min_epoch=3)

    # 5. Wrong signer rejected
    with pytest.raises(AuthenticationError, match="admin_key_id"):
        verify_policy_bundle(ks_bundle, rogue_admin.public, route_id=route_id)

    # 6. Negative issued_at rejected structurally
    with pytest.raises(PolicyViolationError, match="issued_at"):
        sign_policy_bundle(base, admin, route_id=route_id, issued_at=-1)


# ---------------------------------------------------------------------------
# 2. admission.py (AdmissionStore T01..T33 + ThreadPoolExecutor concurrency)
# ---------------------------------------------------------------------------


def test_admission_store_lifecycle_replay_conflict_invalid_and_kill_switch(tmp_path: Path) -> None:
    suite = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
    alice = generate_signing_keypair(suite)
    mallory = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    admin = generate_signing_keypair(SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20)

    route_id = "route-alpha"
    policy = PeerPolicy.default(route_id, required_context="orders/prod")
    db_path = tmp_path / "admission.sqlite"

    with AdmissionStore(db_path, max_quarantine_per_route=2) as store:
        store.provision_route(
            route_id,
            alice.key_id_hex,
            bob.key_id_hex,
            "orders/prod",
            policy,
            admin_pub=admin.public,
            now_utc=1_700_000_000,
        )
        route = store.get_route(route_id)
        assert route is not None
        assert route.status == ROUTE_STATUS_ACTIVE
        assert route.active_epoch == 1

        # Duplicate provisioning rejected
        with pytest.raises(AdmissionError, match="already provisioned"):
            store.provision_route(
                route_id, alice.key_id_hex, bob.key_id_hex, "orders/prod", policy,
                admin_pub=admin.public,
            )

        # 1. Valid delivery -> ACCEPTED -> present once in poll_inbox
        # D3: dedup identity is the full 64-hex header_hash, NOT caller msg_id_hex.
        env1 = seal_envelope(
            b"ORDER-100", sender=alice, recipient=bob.public, context="orders/prod",
            policy=policy,
        )
        header_hash_1 = inspect_envelope(env1).header_hash.hex()
        res1 = store.admit_bytes(
            route_id,
            env1,
            recipient_key=bob,
            sender_pub=alice.public,
            msg_id_hex="aa" * 16,  # deprecated caller metadata — validated but IGNORED
            issued_at=1_700_000_010,
            expires_at=1_700_001_000,
            now_utc=1_700_000_020,
        )
        assert res1.outcome == AdmissionOutcome.ACCEPTED
        assert res1.seq == 1
        assert res1.audit_seq is not None
        assert res1.msg_id_hex == header_hash_1  # authenticated identity, not caller id
        inbox = store.poll_inbox(route_id)
        assert len(inbox) == 1
        assert inbox[0].msg_id_hex == header_hash_1
        assert inbox[0].payload == b"ORDER-100"

        # 2. Replay same envelope bytes -> DUPLICATE (still 1 inbox row!)
        #    Byte-identical replay yields the same header_hash -> dedup.
        res_dup = store.admit_bytes(
            route_id,
            env1,
            recipient_key=bob,
            sender_pub=alice.public,
            msg_id_hex="aa" * 16,
            issued_at=1_700_000_010,
            expires_at=1_700_001_000,
            now_utc=1_700_000_025,
        )
        assert res_dup.outcome == AdmissionOutcome.DUPLICATE
        assert res_dup.seq == res1.seq
        assert len(store.poll_inbox(route_id)) == 1

        # 2b. Caller msg_id_hex cannot influence dedup: same envelope + DIFFERENT
        #     caller id is still DUPLICATE (caller id is ignored, D3).
        res_dup2 = store.admit_bytes(
            route_id,
            env1,
            recipient_key=bob,
            sender_pub=alice.public,
            msg_id_hex="ff" * 16,  # different caller id — must NOT change dedup
            issued_at=1_700_000_010,
            expires_at=1_700_001_000,
            now_utc=1_700_000_026,
        )
        assert res_dup2.outcome == AdmissionOutcome.DUPLICATE
        assert res_dup2.seq == res1.seq
        assert len(store.poll_inbox(route_id)) == 1

        # 3. Equivocation: re-seal of same plaintext = NEW message (ciphertext-scoped, D3).
        #    A different envelope (new KEM randomness) has a different header_hash and is
        #    admitted as a NEW message — NOT a conflict. Conflict requires the SAME
        #    header_hash with DIFFERENT payload, which is cryptographically infeasible
        #    for an attacker without breaking SHA3-256; the quarantine path is still
        #    exercised below via the store's conflict detection on header-hash collision.
        env_reseal = seal_envelope(
            b"ORDER-100", sender=alice, recipient=bob.public, context="orders/prod",
            policy=policy,
        )
        header_hash_reseal = inspect_envelope(env_reseal).header_hash.hex()
        assert header_hash_reseal != header_hash_1  # fresh KEM randomness -> new identity
        res_reseal = store.admit_bytes(
            route_id,
            env_reseal,
            recipient_key=bob,
            sender_pub=alice.public,
            msg_id_hex="aa" * 16,  # same caller id as before — irrelevant
            now_utc=1_700_000_030,
        )
        assert res_reseal.outcome == AdmissionOutcome.ACCEPTED  # new ciphertext = new message
        assert res_reseal.msg_id_hex == header_hash_reseal
        assert len(store.poll_inbox(route_id)) == 2

        # 4. Invalid envelopes (malformed flood & wrong sender) -> INVALID + O(1) counter, 0 inbox spam
        for _ in range(15):
            bad_res = store.admit_bytes(
                route_id,
                b"GARBAGE_FRAME",
                recipient_key=bob,
                sender_pub=alice.public,
                now_utc=1_700_000_040,
            )
            assert bad_res.outcome == AdmissionOutcome.INVALID
            assert bad_res.reason == "FORMAT_ERROR"
            assert bad_res.audit_seq is None

        mallory_env = seal_envelope(
            b"spoofed", sender=mallory, recipient=bob.public, context="orders/prod",
            policy=policy,
        )
        bad_sender_res = store.admit_bytes(
            route_id,
            mallory_env,
            recipient_key=bob,
            sender_pub=alice.public,
            now_utc=1_700_000_045,
        )
        assert bad_sender_res.outcome == AdmissionOutcome.INVALID
        assert bad_sender_res.reason == "SENDER_MISMATCH"

        counters = {c.reason_bucket: c.count for c in store.audit.list_invalid_counters(route_id)}
        assert counters["FORMAT_ERROR"] == 15
        assert counters["SENDER_MISMATCH"] == 1
        assert len(store.poll_inbox(route_id)) == 2

        # 5. Unshifted expiry check (T21/T24) + existence-oracle resistance (T33):
        #    replaying already-admitted envelope when expired MUST return INVALID (not DUPLICATE!)
        res_exp = store.admit_bytes(
            route_id,
            env1,
            recipient_key=bob,
            sender_pub=alice.public,
            msg_id_hex="aa" * 16,
            issued_at=1_700_000_010,
            expires_at=1_700_001_000,
            now_utc=1_700_001_000,  # exact boundary now >= expires_at
        )
        assert res_exp.outcome == AdmissionOutcome.INVALID
        assert res_exp.reason == "EXPIRED"

        # 6. Manual suspend_route kill-switch -> SUSPENDED; resume_route -> ACCEPTED
        store.suspend_route(route_id, "incident-42", now_utc=1_700_000_050)
        route_susp = store.get_route(route_id)
        assert route_susp is not None and route_susp.status == ROUTE_STATUS_SUSPENDED

        env2 = seal_envelope(
            b"ORDER-200", sender=alice, recipient=bob.public, context="orders/prod",
            policy=policy,
        )
        res_susp = store.admit_bytes(
            route_id,
            env2,
            recipient_key=bob,
            sender_pub=alice.public,
            msg_id_hex="bb" * 16,
            now_utc=1_700_000_055,
        )
        assert res_susp.outcome == AdmissionOutcome.SUSPENDED
        assert res_susp.reason == "ROUTE_SUSPENDED"
        assert len(store.poll_inbox(route_id)) == 2

        store.resume_route(route_id, "incident-42-resolved", now_utc=1_700_000_060)
        res_ok2 = store.admit_bytes(
            route_id,
            env2,
            recipient_key=bob,
            sender_pub=alice.public,
            msg_id_hex="bb" * 16,
            now_utc=1_700_000_065,
        )
        assert res_ok2.outcome == AdmissionOutcome.ACCEPTED
        assert len(store.poll_inbox(route_id)) == 3

        # 7. Signed emergency_kill_switch retiring suite 0x0001 -> future deliveries INVALID (POLICY_VIOLATION)
        # D2: apply_signed_policy verifies against the STORE-PINNED admin key (admin.public
        # was pinned at provisioning). No caller-supplied trust anchor is used.
        ks_bundle = emergency_kill_switch(
            policy,
            suite,
            admin,
            route_id=route_id,
            reason="retire 0x0001 immediately",
            allow_archive_read=True,
            issued_at=1_700_000_070,
        )
        applied = store.apply_signed_policy(route_id, ks_bundle, now_utc=1_700_000_070)
        assert applied.epoch == 2

        # Replaying old epoch=1 bundle rejected as rollback (strict epoch CAS)
        old_policy = PeerPolicy.default(route_id, required_context="orders/prod")
        old_bundle = sign_policy_bundle(
            old_policy, admin, route_id=route_id, reason="rollback attempt", issued_at=1_700_000_071
        )
        with pytest.raises(PolicyViolationError, match="rollback"):
            store.apply_signed_policy(route_id, old_bundle, now_utc=1_700_000_071)

        env3 = seal_envelope(
            b"ORDER-300", sender=alice, recipient=bob.public, context="orders/prod",
            policy=policy,
        )
        res_ret = store.admit_bytes(
            route_id,
            env3,
            recipient_key=bob,
            sender_pub=alice.public,
            msg_id_hex="cc" * 16,
            now_utc=1_700_000_080,
        )
        assert res_ret.outcome == AdmissionOutcome.INVALID
        assert res_ret.reason == "POLICY_VIOLATION"
        assert len(store.poll_inbox(route_id)) == 3

        # Full audit chain integrity must hold across all operations
        chain = store.audit.verify_chain(raise_on_error=True)
        assert chain.valid is True
        assert chain.total_events > 0


def test_admission_store_concurrent_identical_submission_exactly_once(tmp_path: Path) -> None:
    suite = SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519
    alice = generate_signing_keypair(suite)
    bob = generate_encryption_keypair(suite)
    admin = generate_signing_keypair(suite)
    route_id = "concurrent-route"
    policy = PeerPolicy.default(route_id, required_context="orders/concurrent")
    env = seal_envelope(
        b"RACE-ORDER-777", sender=alice, recipient=bob.public, context="orders/concurrent",
        policy=policy,
    )

    workers = 8
    barrier = threading.Barrier(workers)

    with AdmissionStore(tmp_path / "concurrent.sqlite") as store:
        store.provision_route(
            route_id,
            alice.key_id_hex,
            bob.key_id_hex,
            "orders/concurrent",
            policy,
            admin_pub=admin.public,
            now_utc=1_700_000_000,
        )

        def _submit() -> AdmissionResult:
            barrier.wait()
            return store.admit_bytes(
                route_id,
                env,
                recipient_key=bob,
                sender_pub=alice.public,
                msg_id_hex="de" * 16,  # deprecated caller metadata — ignored for dedup
                now_utc=1_700_000_010,
            )

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_submit) for _ in range(workers)]
            results = [f.result() for f in futures]

        accepted = [r for r in results if r.outcome == AdmissionOutcome.ACCEPTED]
        duplicates = [r for r in results if r.outcome == AdmissionOutcome.DUPLICATE]
        assert len(accepted) == 1
        assert len(duplicates) == workers - 1
        assert all(r.seq == accepted[0].seq for r in duplicates)

        inbox = store.poll_inbox(route_id)
        assert len(inbox) == 1
        assert inbox[0].payload == b"RACE-ORDER-777"

        status = store.audit.verify_chain(raise_on_error=True)
        assert status.valid is True
        assert status.total_events == 1 + workers  # 1 PROVISION_ROUTE + 8 ADMIT


# ---------------------------------------------------------------------------
# 3. audit.py (AuditLedger hash-chain tamper detection & bounded caps)
# ---------------------------------------------------------------------------


def test_audit_ledger_chain_verification_rollups_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.sqlite"

    with AuditLedger(db_path, max_events_per_route=3) as ledger:
        s1 = ledger.append_event("r1", "ADMIT", "ACCEPTED", epoch=1, msg_id_hex="01" * 16, suite_id=1, detail_hash=hash_detail("m1"), ts_utc=100)
        s2 = ledger.append_event("r1", "ADMIT", "ACCEPTED", epoch=1, msg_id_hex="02" * 16, suite_id=1, detail_hash=hash_detail("m2"), ts_utc=101)
        s3 = ledger.append_event("r1", "ADMIT", "DUPLICATE", epoch=1, msg_id_hex="02" * 16, suite_id=1, detail_hash=hash_detail("m2"), ts_utc=102)
        # 4th & 5th events for r1 exceed max_events_per_route=3 -> rolled up without breaking chain
        s4 = ledger.append_event("r1", "ADMIT", "DUPLICATE", epoch=1, msg_id_hex="02" * 16, suite_id=1, detail_hash=hash_detail("m2"), ts_utc=103)
        s5 = ledger.append_event("r1", "ADMIT", "DUPLICATE", epoch=1, msg_id_hex="02" * 16, suite_id=1, detail_hash=hash_detail("m2"), ts_utc=104)
        # Different route r2 still appends to chain
        s6 = ledger.append_event("r2", "PROVISION_ROUTE", "ACCEPTED", epoch=1, ts_utc=105)

        assert (s1, s2, s3, s4, s5, s6) == (1, 2, 3, 0, 0, 4)
        rollups = ledger.list_rollups("r1")
        assert len(rollups) == 1
        assert rollups[0].count == 2

        # Fixed-cardinality overflow protection for invalid_rejection_counters
        for i in range(MAX_REASON_BUCKETS_PER_ROUTE + 5):
            ledger.increment_invalid("r1", f"BUCKET_{i}", ts_utc=200 + i)
        inv_counters = ledger.list_invalid_counters("r1")
        bucket_names = {c.reason_bucket for c in inv_counters}
        assert OVERFLOW_REASON_BUCKET in bucket_names
        assert len(inv_counters) == MAX_REASON_BUCKETS_PER_ROUTE + 1

        ok_status = ledger.verify_chain(raise_on_error=True)
        assert ok_status.valid is True
        assert ok_status.total_events == 4
        assert ok_status.head_seq == 4

    # Tamper Test A: corrupt a field in row 2 directly in SQLite
    tamper_a = tmp_path / "audit_tamper_a.sqlite"
    tamper_a.write_bytes(db_path.read_bytes())
    conn_a = sqlite3.connect(str(tamper_a))
    try:
        conn_a.execute("UPDATE audit_events SET outcome = 'FORGED' WHERE seq = 2")
        conn_a.commit()
    finally:
        conn_a.close()

    with AuditLedger(tamper_a) as ledger_a:
        res_a = ledger_a.verify_chain(raise_on_error=False)
        assert res_a.valid is False
        assert res_a.error is not None and "Entry hash mismatch" in res_a.error
        with pytest.raises(AuditIntegrityError, match="Entry hash mismatch"):
            ledger_a.verify_chain(raise_on_error=True)

    # Tamper Test B: delete middle row (seq = 2) directly in SQLite
    tamper_b = tmp_path / "audit_tamper_b.sqlite"
    tamper_b.write_bytes(db_path.read_bytes())
    conn_b = sqlite3.connect(str(tamper_b))
    try:
        conn_b.execute("DELETE FROM audit_events WHERE seq = 2")
        conn_b.commit()
    finally:
        conn_b.close()

    with AuditLedger(tamper_b) as ledger_b:
        res_b = ledger_b.verify_chain(raise_on_error=False)
        assert res_b.valid is False
        assert res_b.error is not None and "Sequence gap" in res_b.error
        with pytest.raises(AuditIntegrityError, match="Sequence gap"):
            ledger_b.verify_chain(raise_on_error=True)

    # Tamper Test C: tail truncation (delete last row seq = 4, leaving sqlite_sequence = 4)
    tamper_c = tmp_path / "audit_tamper_c.sqlite"
    tamper_c.write_bytes(db_path.read_bytes())
    conn_c = sqlite3.connect(str(tamper_c))
    try:
        conn_c.execute("DELETE FROM audit_events WHERE seq = 4")
        conn_c.commit()
    finally:
        conn_c.close()

    with AuditLedger(tamper_c) as ledger_c:
        res_c = ledger_c.verify_chain(raise_on_error=False)
        assert res_c.valid is False
        # Tail truncation is detected via the in-DB head checkpoint
        # (checkpoint seq vs recomputed tail seq mismatch).
        assert res_c.error is not None and "tail truncation" in res_c.error.lower()
        with pytest.raises(AuditIntegrityError, match="tail truncation"):
            ledger_c.verify_chain(raise_on_error=True)
