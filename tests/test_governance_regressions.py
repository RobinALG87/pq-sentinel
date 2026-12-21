# SPDX-License-Identifier: Apache-2.0
"""Regression tests for governance, policy, admission and audit hardening.

One test (or parametrized group) per hardening property. Newer public symbols are
referenced via their module (e.g. `audit_mod.NestedTransactionError`) so that a
missing symbol fails the individual test instead of the whole module at import time.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

import pqenv.admission as admission_mod
import pqenv.audit as audit_mod
import pqenv.policy as policy_mod
from pqenv.admission import AdmissionOutcome, AdmissionStore
from pqenv.audit import (
    GENESIS_PREV_HASH,
    AuditInputError,
    AuditLedger,
    compute_audit_entry_hash,
    configure_sqlite_connection,
    hash_detail,
    immediate_transaction,
)
from pqenv.envelope import seal_envelope
from pqenv.errors import (
    AdmissionError,
    AuditIntegrityError,
    KeyValidationError,
    PolicyViolationError,
    PQEnvError,
)
from pqenv.keys import generate_encryption_keypair, generate_signing_keypair
from pqenv.policy import PeerPolicy, validate_route_id
from pqenv.signed_policy import (
    SignedPolicyBundle,
    SignedPolicyError,
    emergency_kill_switch,
    sign_policy_bundle,
)
from pqenv.suites import SuiteId

NOW = 1_700_000_000
ROUTE = "route-gov"
CONTEXT = "orders/prod"
SUITE_1 = int(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
SUITE_4 = int(SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20)
WEIRD_HEX = "aa" + " " * 60 + "bb"  # 64 chars; bytes.fromhex() silently accepts it


@pytest.fixture(scope="module")
def keys() -> SimpleNamespace:
    """Synthetic module-scoped key material (never mutated by tests)."""
    return SimpleNamespace(
        admin=generate_signing_keypair(),
        alice=generate_signing_keypair(),
        mallory=generate_signing_keypair(),
        bob=generate_encryption_keypair(),
        # attacker-side suite-4 keys, used only to produce correctly framed suite-4 bytes
        m4s=generate_signing_keypair(SUITE_4),
        m4r=generate_encryption_keypair(SUITE_4),
    )


@pytest.fixture
def store(tmp_path: Path) -> Iterator[AdmissionStore]:
    s = AdmissionStore(tmp_path / "g2.db")
    yield s
    s.close()


def s1_policy(route: str = ROUTE, epoch: int = 1, **kw: object) -> PeerPolicy:
    """Policy allowing suite 1 only (so suite-4 frames violate policy pre-auth)."""
    base: dict[str, object] = {
        "policy_id": route,
        "epoch": epoch,
        "allowed_suites": frozenset({SUITE_1}),
        "retired_suites": frozenset(),
        "archived_read_suites": frozenset(),
        "revoked_key_ids": frozenset(),
        "required_context": None,
    }
    base.update(kw)
    return PeerPolicy(**base)  # type: ignore[arg-type]


def provision(store: AdmissionStore, keys: SimpleNamespace, route: str = ROUTE) -> PeerPolicy:
    pol = s1_policy(route)
    store.provision_route(
        route, keys.alice.key_id_hex, keys.bob.key_id_hex, CONTEXT, pol,
        admin_pub=keys.admin.public, now_utc=NOW,
    )
    return pol


def seal(keys: SimpleNamespace, policy: PeerPolicy, plaintext: bytes = b"payload") -> bytes:
    return seal_envelope(plaintext, sender=keys.alice, recipient=keys.bob.public, context=CONTEXT, policy=policy)


def admit(store: AdmissionStore, keys: SimpleNamespace, env: bytes, now: int = NOW + 1) -> admission_mod.AdmissionResult:
    return store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=now)


def forged_suite4_frame(keys: SimpleNamespace) -> bytes:
    """Correctly framed suite-4 envelope carrying the ROUTE's sender/recipient ids and context,
    signed by nobody the route trusts (unauthenticated attacker bytes)."""
    raw = bytearray(
        seal_envelope(b"junk", sender=keys.m4s, recipient=keys.m4r.public, context=CONTEXT,
                      policy=PeerPolicy.default("x"))
    )
    raw[10:42] = keys.alice.public.key_id
    raw[42:74] = keys.bob.public.key_id
    return bytes(raw)


def chain_rows(store: AdmissionStore) -> int:
    return int(store._conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0])  # noqa: SLF001


def raw_sql(store: AdmissionStore, sql: str, params: tuple[object, ...] = ()) -> None:
    conn = sqlite3.connect(store._db_path)  # noqa: SLF001 - white-box tamper simulation
    try:
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def counters(store: AdmissionStore) -> dict[str, int]:
    return {c.reason_bucket: c.count for c in store.audit.list_invalid_counters(ROUTE)}


# ---------------------------------------------------------------------------
# Unauthenticated traffic must not consume the hash-chain quota;
# governance events must always be chain-recorded.
# ---------------------------------------------------------------------------


def test_preauth_policy_violation_counted_not_chained(tmp_path: Path, keys: SimpleNamespace) -> None:
    st = AdmissionStore(tmp_path / "flood.db", max_events_per_route=20)
    try:
        provision(st, keys)
        before = chain_rows(st)
        forged = forged_suite4_frame(keys)
        for _ in range(25):
            res = admit(st, keys, forged)
            assert res.outcome == AdmissionOutcome.INVALID
            assert res.reason == "POLICY_VIOLATION"
            assert res.audit_seq is None
        assert chain_rows(st) == before, "unauthenticated frames must not append chain rows"
        assert counters(st).get("POLICY_VIOLATION") == 25
        # the quota is untouched: a legitimate admission is still a chained event
        ok = admit(st, keys, seal(keys, s1_policy()), now=NOW + 2)
        assert ok.outcome == AdmissionOutcome.ACCEPTED and ok.audit_seq is not None and ok.audit_seq > 0
        assert st.audit.verify_chain().valid
    finally:
        st.close()


def test_suspended_route_garbage_not_chained(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    store.suspend_route(ROUTE, "maintenance", now_utc=NOW + 1)
    before = chain_rows(store)
    for _ in range(50):
        res = store.admit_bytes(
            ROUTE, b"\x00garbage", recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=NOW + 2
        )
        assert res.outcome == AdmissionOutcome.SUSPENDED and res.reason == "ROUTE_SUSPENDED"
        assert res.audit_seq is None
    assert chain_rows(store) == before
    assert counters(store).get("ROUTE_SUSPENDED") == 50
    assert store.audit.verify_chain().valid


def test_governance_events_chained_under_saturation(tmp_path: Path, keys: SimpleNamespace) -> None:
    st = AdmissionStore(tmp_path / "sat.db", max_events_per_route=3)
    try:
        pol = provision(st, keys)
        env = seal(keys, pol)
        assert admit(st, keys, env).outcome == AdmissionOutcome.ACCEPTED
        for i in range(5):  # authenticated replays saturate the normal quota
            assert admit(st, keys, env, now=NOW + 2 + i).outcome == AdmissionOutcome.DUPLICATE
        assert st.audit.list_rollups(ROUTE), "normal quota must be saturated for this test"

        st.suspend_route(ROUTE, "incident", now_utc=NOW + 10)
        st.resume_route(ROUTE, "resolved", now_utc=NOW + 11)
        live = st.get_route(ROUTE)
        assert live is not None
        ks = emergency_kill_switch(live.policy, SUITE_1, keys.admin, route_id=ROUTE, reason="broken",
                                   issued_at=NOW + 12)
        applied = st.apply_signed_policy(ROUTE, ks, now_utc=NOW + 12)
        events = st.audit.list_events(ROUTE, limit=1000)
        actions = [(e.action, e.outcome) for e in events]
        assert ("SUSPEND_ROUTE", "SUSPENDED") in actions
        assert ("RESUME_ROUTE", "ACTIVE") in actions
        accepted = [e for e in events if e.action == "APPLY_POLICY" and e.outcome == "ACCEPTED"]
        assert len(accepted) == 1 and accepted[0].detail_hash == applied.policy_hash_hex()
        # after the kill switch, the retired suite is a pre-auth counter, not a chain row
        before = chain_rows(st)
        res = admit(st, keys, seal(keys, pol, b"late"), now=NOW + 13)
        assert res.outcome == AdmissionOutcome.INVALID and res.reason == "POLICY_VIOLATION"
        assert res.audit_seq is None and chain_rows(st) == before
        assert st.audit.verify_chain().valid
    finally:
        st.close()


# ---------------------------------------------------------------------------
# Security-relevant route columns are bound into the chain.
# ---------------------------------------------------------------------------


def test_sender_swap_detected_by_admission_and_verify_chain(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    raw_sql(store, "UPDATE routes SET sender_id = ? WHERE route_id = ?", (keys.mallory.key_id_hex, ROUTE))
    env = seal_envelope(b"forged-by-mallory", sender=keys.mallory, recipient=keys.bob.public,
                        context=CONTEXT, policy=pol)
    with pytest.raises(AuditIntegrityError):
        store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.mallory.public, now_utc=NOW + 1)
    assert store.poll_inbox(ROUTE) == []
    status = store.audit.verify_chain()
    assert not status.valid and "route state" in (status.error or "").lower()
    with pytest.raises(AuditIntegrityError):
        store.audit.verify_chain(raise_on_error=True)


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("sender_id", "cd" * 32),
        ("recipient_id", "ab" * 32),
        ("expected_context", "evil/context"),
        ("status", "SUSPENDED"),
        ("active_epoch", 7),
    ],
)
def test_route_column_tamper_detected_by_verify_chain(
    store: AdmissionStore, keys: SimpleNamespace, column: str, value: object
) -> None:
    provision(store, keys)
    assert store.audit.verify_chain().valid
    raw_sql(store, f"UPDATE routes SET {column} = ? WHERE route_id = ?", (value, ROUTE))  # static column names
    status = store.audit.verify_chain()
    assert not status.valid and "route state" in (status.error or "").lower()


def test_policy_json_semantic_tamper_detected(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    # canonical, loadable JSON that silently re-allows suite 4 at the same epoch
    tampered = s1_policy(allowed_suites=frozenset({SUITE_1, SUITE_4}))
    raw_sql(store, "UPDATE routes SET policy_json = ? WHERE route_id = ?", (tampered.to_json(), ROUTE))
    assert not store.audit.verify_chain().valid
    with pytest.raises(AuditIntegrityError):
        admit(store, keys, seal(keys, s1_policy()))
    bundle = sign_policy_bundle(s1_policy(epoch=2, allowed_suites=frozenset({SUITE_1, SUITE_4})),
                                keys.admin, route_id=ROUTE, issued_at=NOW + 10)
    with pytest.raises(AuditIntegrityError):
        store.apply_signed_policy(ROUTE, bundle, now_utc=NOW + 11)
    rejected = [e for e in store.audit.list_events(ROUTE, limit=100) if e.outcome == "REJECTED"]
    assert rejected and rejected[-1].detail_hash == hash_detail("ROUTE_RECORD_INTEGRITY")
    rec = store.get_route(ROUTE)  # operators can still inspect the row
    assert rec is not None and rec.active_epoch == 1


def test_status_flip_detected_and_resume_refused(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    store.suspend_route(ROUTE, "incident", now_utc=NOW + 1)
    raw_sql(store, "UPDATE routes SET status = 'ACTIVE' WHERE route_id = ?", (ROUTE,))
    with pytest.raises(AuditIntegrityError):
        admit(store, keys, seal(keys, s1_policy()), now=NOW + 2)
    assert not store.audit.verify_chain().valid
    with pytest.raises(AuditIntegrityError):
        store.resume_route(ROUTE, "resume over tampered state", now_utc=NOW + 3)
    last = store.audit.list_events(ROUTE, limit=100)[-1]
    assert (last.action, last.outcome) == ("RESUME_ROUTE", "REJECTED")
    assert last.detail_hash == hash_detail("ROUTE_STATE_INTEGRITY")


def test_suspend_on_tampered_route_succeeds_without_laundering(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    provision(store, keys)
    raw_sql(store, "UPDATE routes SET sender_id = ? WHERE route_id = ?", (keys.mallory.key_id_hex, ROUTE))
    store.suspend_route(ROUTE, "tamper suspected", now_utc=NOW + 1)  # safety action never blocked
    rec = store.get_route(ROUTE)
    assert rec is not None and rec.status == "SUSPENDED"
    assert not store.audit.verify_chain().valid, "suspend must not re-anchor a tampered state"
    with pytest.raises(AuditIntegrityError):
        store.resume_route(ROUTE, "attacker resume", now_utc=NOW + 2)


def test_legit_governance_keeps_anchor_consistent(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    assert admit(store, keys, seal(keys, pol)).outcome == AdmissionOutcome.ACCEPTED
    store.suspend_route(ROUTE, "a", now_utc=NOW + 2)
    store.resume_route(ROUTE, "b", now_utc=NOW + 3)
    store.apply_signed_policy(
        ROUTE, sign_policy_bundle(s1_policy(epoch=2), keys.admin, route_id=ROUTE, issued_at=NOW + 4), now_utc=NOW + 4
    )
    assert admit(store, keys, seal(keys, pol, b"two"), now=NOW + 5).outcome == AdmissionOutcome.ACCEPTED
    gov = [e for e in store.audit.list_events(ROUTE, limit=100)
           if e.action in {"PROVISION_ROUTE", "SUSPEND_ROUTE", "RESUME_ROUTE", "APPLY_POLICY"}
           and e.outcome != "REJECTED"]
    assert len(gov) == 4
    assert all(len(e.msg_id_hex) == 64 for e in gov), "governance events carry the route-state anchor"
    assert store.audit.verify_chain(raise_on_error=True).valid


def test_legacy_unanchored_route_keeps_verifying_then_anchors(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """DBs written by the pre-fix code have PROVISION_ROUTE events with msg_id_hex == ''.
    Simulate one by a consistent rewrite; it must keep verifying and keep admitting until
    the next governance event anchors it."""
    pol = provision(store, keys)
    conn = sqlite3.connect(store._db_path)  # noqa: SLF001
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM audit_events WHERE seq = 1").fetchone()
    h = compute_audit_entry_hash(
        seq=1, ts_utc=row["ts_utc"], route_id=row["route_id"], action=row["action"], outcome=row["outcome"],
        epoch=row["epoch"], msg_id_hex="", suite_id=row["suite_id"], detail_hash=row["detail_hash"],
        prev_hash=GENESIS_PREV_HASH,
    )
    conn.execute("UPDATE audit_events SET msg_id_hex = '', entry_hash = ? WHERE seq = 1", (h,))
    conn.execute("UPDATE audit_head SET head_hash = ? WHERE id = 1", (h,))
    conn.commit()
    conn.close()
    assert store.audit.verify_chain().valid
    assert admit(store, keys, seal(keys, pol)).outcome == AdmissionOutcome.ACCEPTED
    store.suspend_route(ROUTE, "anchor me", now_utc=NOW + 2)  # first anchored governance event
    raw_sql(store, "UPDATE routes SET sender_id = ? WHERE route_id = ?", (keys.mallory.key_id_hex, ROUTE))
    assert not store.audit.verify_chain().valid


# ---------------------------------------------------------------------------
# Strict 64-hex everywhere (no internal whitespace / non-ASCII digits).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [WEIRD_HEX, "ab" * 31 + " a", "\u0661" * 64, "zz" * 32])
def test_revoke_key_and_from_dict_reject_noncanonical_hex(bad: str) -> None:
    pol = PeerPolicy.default(ROUTE)
    with pytest.raises(PolicyViolationError):
        pol.revoke_key(bad)
    with pytest.raises(ValueError):  # backward compatible: still a ValueError for old callers
        pol.revoke_key(bad)
    d = pol.to_dict()
    d["revoked_key_ids"] = [bad]
    with pytest.raises(PolicyViolationError):
        PeerPolicy.from_dict(d)


def test_store_audit_and_bundle_reject_noncanonical_hex(store: AdmissionStore, keys: SimpleNamespace) -> None:
    with pytest.raises(AdmissionError):
        store.provision_route(ROUTE, WEIRD_HEX, keys.bob.key_id_hex, CONTEXT, s1_policy(),
                              admin_pub=keys.admin.public, now_utc=NOW)
    assert store.get_route(ROUTE) is None
    provision(store, keys)
    with pytest.raises(AuditInputError):
        store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, detail_hash=WEIRD_HEX, ts_utc=NOW + 1)
    b = sign_policy_bundle(s1_policy(epoch=2), keys.admin, route_id=ROUTE, issued_at=NOW)
    d = b.to_dict()
    d["admin_key_id"] = WEIRD_HEX
    with pytest.raises(SignedPolicyError) as ei:
        SignedPolicyBundle.from_dict(d)
    assert ei.value.code == "BAD_ADMIN_KEY_ID"
    # surrounding whitespace / upper case keep their documented normalization
    assert PeerPolicy.default(ROUTE).revoke_key(" " + "AB" * 32 + " ").revoked_key_ids == frozenset({"ab" * 32})


# ---------------------------------------------------------------------------
# Bounded epoch, typed + audited, no governance freeze.
# ---------------------------------------------------------------------------


def test_policy_epoch_bounds_typed() -> None:
    max_epoch = policy_mod.MAX_POLICY_EPOCH
    assert max_epoch == 2**63 - 1
    s1_policy(epoch=max_epoch)
    for bad in (max_epoch + 1, 2**64, 0, -1):
        with pytest.raises(PolicyViolationError):
            s1_policy(epoch=bad)


def test_epoch_jump_rejected_audited_and_no_freeze(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    step = admission_mod.MAX_EPOCH_STEP
    too_far = sign_policy_bundle(s1_policy(epoch=1 + step + 1), keys.admin, route_id=ROUTE, issued_at=NOW + 1)
    with pytest.raises(SignedPolicyError) as ei:
        store.apply_signed_policy(ROUTE, too_far, now_utc=NOW + 1)
    assert ei.value.code == "EPOCH_JUMP_TOO_LARGE"
    rejected = [e for e in store.audit.list_events(ROUTE, limit=100) if e.outcome == "REJECTED"]
    assert rejected[-1].detail_hash == hash_detail("EPOCH_JUMP_TOO_LARGE")
    rec = store.get_route(ROUTE)
    assert rec is not None and rec.active_epoch == 1
    # the largest allowed jump is accepted, and the route can still be governed afterwards
    far = sign_policy_bundle(s1_policy(epoch=1 + step), keys.admin, route_id=ROUTE, issued_at=NOW + 2)
    assert store.apply_signed_policy(ROUTE, far, now_utc=NOW + 2).epoch == 1 + step
    rec = store.get_route(ROUTE)
    assert rec is not None
    ks = emergency_kill_switch(rec.policy, SUITE_1, keys.admin, route_id=ROUTE, reason="x", issued_at=NOW + 3)
    assert store.apply_signed_policy(ROUTE, ks, now_utc=NOW + 3).epoch == 2 + step
    assert store.audit.verify_chain().valid


# ---------------------------------------------------------------------------
# Unicode route-id / token / context hardening.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["r\ud800", "r\u0085x", "r\u202ex", "r\u200bx", "r\u2066x", "r\ufeffx", "r\u2028x"])
def test_route_id_rejects_surrogates_c1_bidi_zero_width(store: AdmissionStore, bad: str) -> None:
    with pytest.raises(PolicyViolationError):
        validate_route_id(bad)
    with pytest.raises(PolicyViolationError):
        store.get_route(bad)
    with pytest.raises(AuditInputError):
        store.audit.list_events(bad)


def test_tokens_reason_and_context_reject_unencodable_or_invisible(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    assert validate_route_id("rutt-\u00e5\u00e4\u00f6") == "rutt-\u00e5\u00e4\u00f6"  # ordinary Unicode is fine
    provision(store, keys)
    with pytest.raises(AuditInputError):
        store.audit.append_event(ROUTE, "AD\u202eMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 1)
    with pytest.raises(AuditInputError):
        store.audit.increment_invalid(ROUTE, "B\ud800", ts_utc=NOW + 1)
    with pytest.raises(SignedPolicyError) as ei:
        sign_policy_bundle(s1_policy(epoch=2), keys.admin, route_id=ROUTE, reason="x\ud800", issued_at=NOW)
    assert ei.value.code == "BAD_REASON"
    with pytest.raises(PolicyViolationError):
        store.provision_route("route-ctx", keys.alice.key_id_hex, keys.bob.key_id_hex, "ctx\ud800",
                              s1_policy("route-ctx"), admin_pub=keys.admin.public, now_utc=NOW)


# ---------------------------------------------------------------------------
# Nested transaction must raise, never silently roll back the outer one.
# ---------------------------------------------------------------------------


def test_nested_transaction_raises_and_outer_rolls_back(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    before_events = chain_rows(store)
    with store._lock:  # noqa: SLF001
        with pytest.raises(audit_mod.NestedTransactionError):
            with immediate_transaction(store._conn):  # noqa: SLF001
                store._conn.execute(  # noqa: SLF001
                    "UPDATE routes SET updated_at = 4242 WHERE route_id = ?", (ROUTE,)
                )
                store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 1)
    assert not store._conn.in_transaction  # noqa: SLF001
    rec = store.get_route(ROUTE)
    assert rec is not None and rec.updated_at != 4242, "outer write must roll back as a unit"
    assert chain_rows(store) == before_events
    # an un-owned stale transaction is still recovered
    store._conn.execute("BEGIN")  # noqa: SLF001
    assert store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 2) >= 1
    assert store.audit.verify_chain().valid


# ---------------------------------------------------------------------------
# COMMIT failure must not leave the write transaction open.
# ---------------------------------------------------------------------------


def test_commit_failure_rolls_back_and_is_typed(tmp_path: Path) -> None:
    conn = sqlite3.connect(str(tmp_path / "commit.db"), isolation_level=None, check_same_thread=False)
    configure_sqlite_connection(conn)  # foreign_keys=ON
    conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
    conn.execute(
        "CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER "
        "REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)"
    )
    try:
        with pytest.raises(PQEnvError):
            with immediate_transaction(conn):
                conn.execute("INSERT INTO child (id, pid) VALUES (1, 99)")  # deferred FK: fails at COMMIT
        assert not conn.in_transaction, "COMMIT failure must roll back and release the write lock"
        assert conn.execute("SELECT COUNT(*) FROM child").fetchone()[0] == 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Reserved governance action names; provisioning refuses squatted ids.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("action", ["PROVISION_ROUTE", "APPLY_POLICY", "SUSPEND_ROUTE", "RESUME_ROUTE"])
def test_public_append_rejects_reserved_actions_on_store(
    store: AdmissionStore, keys: SimpleNamespace, action: str
) -> None:
    with pytest.raises(AuditInputError):
        store.audit.append_event("future-route", action, "ACCEPTED", epoch=1, ts_utc=NOW)
    provision(store, keys, route="future-route")  # the squat attempt left nothing behind
    assert store.audit.verify_chain().valid


def test_standalone_ledger_keeps_generic_actions(tmp_path: Path) -> None:
    with AuditLedger(tmp_path / "standalone.db") as ledger:
        assert ledger.append_event("r", "PROVISION_ROUTE", "ACCEPTED", epoch=1, ts_utc=NOW) == 1
        assert ledger.verify_chain().valid


def test_provision_refuses_preexisting_provision_event(store: AdmissionStore, keys: SimpleNamespace) -> None:
    with store._lock, immediate_transaction(store._conn):  # noqa: SLF001 - simulate a squat via the internal API
        AuditLedger.append_event_in_tx(
            store._conn, "squat", "PROVISION_ROUTE", "ACCEPTED", 1, detail_hash="ab" * 32, ts_utc=NOW  # noqa: SLF001
        )
    with pytest.raises(AuditIntegrityError):
        provision(store, keys, route="squat")
    assert store.get_route("squat") is None


# ---------------------------------------------------------------------------
# Role separation and strict PeerPolicy constructor types.
# ---------------------------------------------------------------------------


def test_provision_rejects_admin_equal_sender(store: AdmissionStore, keys: SimpleNamespace) -> None:
    with pytest.raises(KeyValidationError):
        store.provision_route(ROUTE, keys.alice.key_id_hex, keys.bob.key_id_hex, CONTEXT, s1_policy(),
                              admin_pub=keys.alice.public, now_utc=NOW)
    assert store.get_route(ROUTE) is None


@pytest.mark.parametrize(
    "kw",
    [
        {"epoch": True},
        {"epoch": 1.0},
        {"policy_id": 5},
        {"policy_id": " "},
        {"required_context": 5},
        {"allowed_suites": frozenset({True})},
        {"revoked_key_ids": frozenset({WEIRD_HEX})},
        {"allowed_suites": [SUITE_1]},
    ],
)
def test_peer_policy_constructor_strict_types(kw: dict[str, object]) -> None:
    with pytest.raises(PolicyViolationError):
        s1_policy(**kw)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Bounded rollups; ADMIT rollups do not carry payload digests.
# ---------------------------------------------------------------------------


def test_rollup_cardinality_bounded_standalone(tmp_path: Path) -> None:
    cap = audit_mod.MAX_ROLLUP_KEYS_PER_ROUTE
    with AuditLedger(tmp_path / "roll.db", max_events_per_route=1) as ledger:
        ledger.append_event("r", "ADMIT", "ACCEPTED", epoch=1, ts_utc=1)
        n = cap + 50
        for i in range(n):
            assert ledger.append_event("r", "ADMIT", "ACCEPTED", epoch=1, detail_hash=hash_detail(str(i)),
                                       ts_utc=2 + i) == 0
        rollups = ledger.list_rollups("r")
        assert len(rollups) <= cap + 1
        assert sum(r.count for r in rollups) == n, "overflow must aggregate, not drop"
        assert any(r.action == audit_mod.OVERFLOW_REASON_BUCKET for r in rollups)
        assert ledger.verify_chain().valid


def test_admit_rollup_is_fixed_key_not_payload_digest(tmp_path: Path, keys: SimpleNamespace) -> None:
    st = AdmissionStore(tmp_path / "roll2.db", max_events_per_route=2)
    try:
        pol = provision(st, keys)
        payloads = [f"msg-{i}".encode() for i in range(12)]
        for i, p in enumerate(payloads):
            assert admit(st, keys, seal(keys, pol, p), now=NOW + 1 + i).outcome == AdmissionOutcome.ACCEPTED
        rollups = st.audit.list_rollups(ROUTE)
        assert len(rollups) == 1
        digests = {hashlib.sha3_256(p).hexdigest() for p in payloads}
        assert rollups[0].detail_hash not in digests
        chained = [e for e in st.audit.list_events(ROUTE, limit=100) if e.action == "ADMIT"]
        assert len(chained) + rollups[0].count == len(payloads)
    finally:
        st.close()


# ---------------------------------------------------------------------------
# Strict integer bounds on admission / governance inputs and readers.
# ---------------------------------------------------------------------------


def test_admit_timestamp_bounds_typed(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    res = store.admit_bytes(ROUTE, seal(keys, pol), recipient_key=keys.bob, sender_pub=keys.alice.public,
                            expires_at=2**64, now_utc=NOW + 1)
    assert res.outcome == AdmissionOutcome.INVALID and res.reason == "INVALID_TIMESTAMP"
    for kwargs in ({"issued_at": True}, {"expires_at": 1.5}, {"now_utc": 1.5}, {"now_utc": True}):
        with pytest.raises(AdmissionError):
            store.admit_bytes(ROUTE, seal(keys, pol, b"t"), recipient_key=keys.bob,
                              sender_pub=keys.alice.public, **kwargs)
    bundle = sign_policy_bundle(s1_policy(epoch=2), keys.admin, route_id=ROUTE, issued_at=NOW)
    with pytest.raises(AdmissionError):
        store.apply_signed_policy(ROUTE, bundle, now_utc=2**64)
    assert store.audit.verify_chain().valid


def test_inbox_reader_storage_class_tamper_typed(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    assert admit(store, keys, seal(keys, pol)).outcome == AdmissionOutcome.ACCEPTED
    raw_sql(store, "UPDATE inbox SET suite_id = 'x' WHERE route_id = ?", (ROUTE,))
    with pytest.raises(AuditIntegrityError):
        store.poll_inbox(ROUTE)


# ---------------------------------------------------------------------------
# Resource bounds and duplicate rejection when parsing policies/bundles.
# ---------------------------------------------------------------------------


def test_policy_list_bounds_and_duplicates(tmp_path: Path, keys: SimpleNamespace) -> None:
    d = PeerPolicy.default(ROUTE).to_dict()
    dup = dict(d)
    dup["allowed_suites"] = [SUITE_1, SUITE_1]
    with pytest.raises(PolicyViolationError):
        PeerPolicy.from_dict(dup)
    dup_rev = dict(d)
    dup_rev["revoked_key_ids"] = ["ab" * 32, "ab" * 32]
    with pytest.raises(PolicyViolationError):
        PeerPolicy.from_dict(dup_rev)
    many = dict(d)
    many["revoked_key_ids"] = [f"{i:064x}" for i in range(policy_mod.MAX_REVOKED_KEY_IDS + 1)]
    with pytest.raises(PolicyViolationError):
        PeerPolicy.from_dict(many)
    big = tmp_path / "big.json"
    big.write_text(json.dumps(d) + " " * policy_mod.MAX_POLICY_JSON_BYTES, encoding="utf-8")
    with pytest.raises(PolicyViolationError):
        PeerPolicy.load(big)
    bundle = sign_policy_bundle(s1_policy(epoch=2), keys.admin, route_id=ROUTE, issued_at=NOW)
    big_b = tmp_path / "big_bundle.json"
    big_b.write_text(bundle.to_json() + " " * policy_mod.MAX_POLICY_JSON_BYTES, encoding="utf-8")
    with pytest.raises(SignedPolicyError):
        SignedPolicyBundle.load(big_b)
    # control: a normal file still round-trips
    ok = tmp_path / "ok.json"
    bundle.save(ok)
    assert SignedPolicyBundle.load(ok) == bundle


# ---------------------------------------------------------------------------
# signed_policy: classical ECDSA sign/verify (low-S on sign, lenient verify)
# ---------------------------------------------------------------------------

P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
SUITE_2 = int(SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384)


def _forged_suite(suite_id: int, *, sig_cl_len: int) -> object:
    """A non-registry copy of a hybrid suite that claims to be PQ-only."""
    import dataclasses

    from pqenv.suites import SUITE_BY_ID

    return dataclasses.replace(SUITE_BY_ID[suite_id], is_hybrid=False, sig_cl_len=sig_cl_len)


def _swap_suite(key: object, suite: object) -> None:
    object.__setattr__(key, "suite", suite)


def _p384_policy_bundle(admin: object, epoch: int = 2) -> SignedPolicyBundle:
    return sign_policy_bundle(s1_policy(epoch=epoch), admin, route_id=ROUTE, issued_at=NOW)  # type: ignore[arg-type]


def _with_sig_cl(bundle: SignedPolicyBundle, sig_cl: bytes) -> SignedPolicyBundle:
    import base64
    import dataclasses

    b64 = base64.urlsafe_b64encode(sig_cl).rstrip(b"=").decode("ascii") if sig_cl else ""
    return dataclasses.replace(bundle, sig_cl_b64=b64)


def test_ecdsa_policy_signatures_are_low_s() -> None:
    import base64

    admin = generate_signing_keypair(SUITE_2)
    for i in range(40):
        bundle = _p384_policy_bundle(admin, epoch=2 + i)
        raw = bundle.sig_cl_b64 + "=" * (-len(bundle.sig_cl_b64) % 4)
        sig = base64.urlsafe_b64decode(raw)
        assert len(sig) == 96
        assert int.from_bytes(sig[48:], "big") <= P384_N // 2


def test_high_s_policy_signature_still_verifies() -> None:
    import base64

    from pqenv.signed_policy import verify_policy_bundle

    admin = generate_signing_keypair(SUITE_2)
    bundle = _p384_policy_bundle(admin)
    raw = base64.urlsafe_b64decode(bundle.sig_cl_b64 + "=" * (-len(bundle.sig_cl_b64) % 4))
    r, s = raw[:48], int.from_bytes(raw[48:], "big")
    high = _with_sig_cl(bundle, r + (P384_N - s).to_bytes(48, "big"))
    assert verify_policy_bundle(high, admin.public, route_id=ROUTE).epoch == 2  # high-S stays verifiable for compatibility


@pytest.mark.parametrize("suite_id,cl_len", [(SUITE_1, 64), (SUITE_1, 0), (SUITE_2, 96), (SUITE_4, 114)])
def test_swapped_suite_admin_pub_never_skips_classical_check(suite_id: int, cl_len: int) -> None:
    from pqenv.errors import AuthenticationError
    from pqenv.keys import SigningPublicKey
    from pqenv.signed_policy import verify_policy_bundle

    admin = generate_signing_keypair(suite_id)
    bundle = _p384_policy_bundle(admin)
    forged = _with_sig_cl(bundle, b"\x00" * cl_len)
    # Control: the genuine registry key rejects an all-zero classical signature.
    with pytest.raises(AuthenticationError):
        verify_policy_bundle(forged, admin.public, route_id=ROUTE)
    pub = SigningPublicKey.from_dict(admin.public.to_dict())
    _swap_suite(pub, _forged_suite(suite_id, sig_cl_len=cl_len))
    with pytest.raises(AuthenticationError):
        verify_policy_bundle(forged, pub, route_id=ROUTE)
    with pytest.raises(AuthenticationError):  # even the genuine bundle: the key is untrusted
        verify_policy_bundle(bundle, pub, route_id=ROUTE)


def test_swapped_suite_admin_key_cannot_sign() -> None:
    admin = generate_signing_keypair(SUITE_1)
    _swap_suite(admin, _forged_suite(SUITE_1, sig_cl_len=0))
    with pytest.raises(SignedPolicyError) as ei:
        _p384_policy_bundle(admin)
    assert ei.value.code == "BAD_ADMIN_KEY"


def test_store_apply_all_zero_classical_sig_rejected_and_audited(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    from pqenv.errors import AuthenticationError

    provision(store, keys)
    bundle = _with_sig_cl(_p384_policy_bundle(keys.admin), b"\x00" * 64)
    with pytest.raises(AuthenticationError):
        store.apply_signed_policy(ROUTE, bundle, now_utc=NOW)
    last = store.audit.list_events(ROUTE, limit=100)[-1]
    assert (last.action, last.outcome) == ("APPLY_POLICY", "REJECTED")


@pytest.mark.parametrize("bad", [True, False, "\u0661", "1_0", object()])
def test_policy_suite_resolution_errors_are_typed(bad: object) -> None:
    pol = s1_policy()
    with pytest.raises(PolicyViolationError):
        pol.retire_suite(bad)  # type: ignore[arg-type]
    with pytest.raises(ValueError):  # backward compatible: still a ValueError
        pol.retire_suite(bad)  # type: ignore[arg-type]
    with pytest.raises(PolicyViolationError):
        PeerPolicy.default(ROUTE, allowed_suites=(bad,))  # type: ignore[arg-type]
