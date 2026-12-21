# SPDX-License-Identifier: Apache-2.0
"""Regression tests for governance and audit hardening (secure assertions).

Every test asserts the SECURE behavior of `pqenv/policy.py`,
`pqenv/signed_policy.py`, `pqenv/admission.py` and `pqenv/audit.py`. Every
seal/open call passes an explicit `PeerPolicy` (policy is mandatory). All keys
and databases are synthetic; no network, no real credentials.

Areas covered:
- admin-key pinning and route binding at provisioning;
- authenticated dedup identity and audit hash-chain integrity;
- the chain-verifiable admin-pin binding: `AuditLedger.verify_chain`
  cross-checks every provisioned admin-pin binding against its chained
  PROVISION_ROUTE event (via the shared `check_admin_pin_binding` rule), so a
  routes-table pin swap makes verify_chain report invalid / raise a typed
  `AuditIntegrityError` instead of a false VALID. Standalone ledgers (no routes
  table / pre-pinning schema) keep their prior behavior; a full, internally
  consistent database rewrite remains the documented undetected residual;
- typed fail-closed audit checkpoint / max-seq validation;
- typed routes-loader integrity errors with a REJECTED audit event;
- quota-saturation-resistant rejection events with reason-preserving rollup
  keys and a reserved security channel;
- strict canonical base64url in bundle signature fields;
- strict, non-coercing policy/bundle JSON parsing;
- the documented caller-controlled now_utc/max_clock_skew library trust boundary.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from pqenv.admission import (
    AdmissionOutcome,
    AdmissionStore,
    RouteRecord,
    compute_admin_pin_binding,
)
from pqenv.audit import (
    GENESIS_PREV_HASH,
    AuditEvent,
    AuditInputError,
    AuditLedger,
    StoreBusyError,
    compute_audit_entry_hash,
    hash_detail,
)
from pqenv.envelope import inspect_envelope, open_envelope, seal_envelope
from pqenv.errors import (
    AdmissionError,
    AuditIntegrityError,
    AuthenticationError,
    PolicyViolationError,
)
from pqenv.keys import (
    SigningPublicKey,
    generate_encryption_keypair,
    generate_signing_keypair,
)
from pqenv.policy import PeerPolicy, validate_route_id
from pqenv.signed_policy import (
    SignedPolicyBundle,
    SignedPolicyError,
    emergency_kill_switch,
    sign_policy_bundle,
    verify_policy_bundle,
)
from pqenv.suites import SuiteId

NOW = 1_700_000_000
ROUTE = "route-A"
ROUTE_B = "route-B"
CONTEXT = "orders/prod"
ALL_SUITES = frozenset(int(s) for s in SuiteId)
SUITE_1 = int(SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519)
SUITE_4 = int(SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20)


@pytest.fixture(scope="module")
def keys() -> SimpleNamespace:
    """Synthetic module-scoped key material (never mutated by tests)."""
    return SimpleNamespace(
        admin=generate_signing_keypair(),
        admin_b=generate_signing_keypair(),
        attacker=generate_signing_keypair(),
        alice=generate_signing_keypair(),
        bob=generate_encryption_keypair(),
    )


@pytest.fixture
def store(tmp_path: Path, keys: SimpleNamespace) -> Iterator[AdmissionStore]:
    s = AdmissionStore(tmp_path / "governance.db")
    yield s
    s.close()


def make_policy(
    route: str,
    epoch: int,
    *,
    allowed: frozenset[int] | None = None,
    retired: frozenset[int] = frozenset(),
    archive: frozenset[int] = frozenset(),
    revoked: frozenset[str] = frozenset(),
    required_context: str | None = None,
) -> PeerPolicy:
    return PeerPolicy(
        policy_id=route,
        epoch=epoch,
        allowed_suites=ALL_SUITES if allowed is None else allowed,
        retired_suites=retired,
        archived_read_suites=archive,
        revoked_key_ids=revoked,
        required_context=required_context,
    )


def provision(
    store: AdmissionStore,
    keys: SimpleNamespace,
    route: str = ROUTE,
    policy: PeerPolicy | None = None,
    *,
    admin: SigningPublicKey | None = None,
    context: str = CONTEXT,
    now: int = NOW,
) -> PeerPolicy:
    pol = policy if policy is not None else PeerPolicy.default(policy_id=route)
    store.provision_route(
        route,
        keys.alice.key_id_hex,
        keys.bob.key_id_hex,
        context,
        pol,
        admin_pub=admin if admin is not None else keys.admin.public,
        now_utc=now,
    )
    return pol


def seal(keys: SimpleNamespace, policy: PeerPolicy, plaintext: bytes = b"payload", context: str = CONTEXT) -> bytes:
    """Seal with an EXPLICIT policy (policy is mandatory)."""
    return seal_envelope(
        plaintext,
        sender=keys.alice,
        recipient=keys.bob.public,
        context=context,
        policy=policy,
    )


def rejected_events(store: AdmissionStore, route: str) -> list[AuditEvent]:
    return [
        e
        for e in store.audit.list_events(route, limit=10000)
        if e.action == "APPLY_POLICY" and e.outcome == "REJECTED"
    ]


def sql(store: AdmissionStore) -> sqlite3.Connection:
    """White-box second connection for tamper simulation (WAL allows it)."""
    conn = sqlite3.connect(store._db_path)  # noqa: SLF001 - intentional white-box test
    conn.row_factory = sqlite3.Row
    return conn


def route_record(store: AdmissionStore, route: str) -> RouteRecord:
    """Typing helper: tests only call `get_route` on provisioned routes.

    `cast` is a runtime no-op, so this changes no test behavior; it only satisfies
    `mypy --strict` about the `RouteRecord | None` return type.
    """
    return cast(RouteRecord, store.get_route(route))


# ---------------------------------------------------------------------------
# Provisioning and store-pinned admin authority
# ---------------------------------------------------------------------------


def test_provision_requires_admin_pub(store: AdmissionStore, keys: SimpleNamespace) -> None:
    with pytest.raises(TypeError):
        store.provision_route(  # type: ignore[call-arg]
            ROUTE, keys.alice.key_id_hex, keys.bob.key_id_hex, CONTEXT,
            PeerPolicy.default(policy_id=ROUTE), now_utc=NOW,
        )


def test_provision_rejects_non_key_admin_pub(store: AdmissionStore, keys: SimpleNamespace) -> None:
    with pytest.raises(Exception) as ei:
        store.provision_route(
            ROUTE, keys.alice.key_id_hex, keys.bob.key_id_hex, CONTEXT,
            PeerPolicy.default(policy_id=ROUTE), admin_pub="not-a-key", now_utc=NOW,  # type: ignore[arg-type]
        )
    assert not isinstance(ei.value, TypeError)


def test_provision_rejects_epoch_squatting(store: AdmissionStore, keys: SimpleNamespace) -> None:
    squatting = make_policy(ROUTE, 1_000_000)
    with pytest.raises(PolicyViolationError):
        provision(store, keys, policy=squatting)
    assert store.get_route(ROUTE) is None


def test_provision_rejects_policy_id_mismatch(store: AdmissionStore, keys: SimpleNamespace) -> None:
    bad = PeerPolicy.default(policy_id="some-other-policy")
    with pytest.raises(PolicyViolationError):
        provision(store, keys, policy=bad)


def test_provision_rejects_overlong_and_control_route_ids(store: AdmissionStore, keys: SimpleNamespace) -> None:
    with pytest.raises(PolicyViolationError):
        provision(store, keys, route="r" * 129)
    with pytest.raises(PolicyViolationError):
        provision(store, keys, route="bad\nroute")
    with pytest.raises(PolicyViolationError):
        validate_route_id("   ")
    # boundary: exactly 128 chars is accepted
    ok_route = "r" * 128
    provision(store, keys, route=ok_route)
    assert store.get_route(ok_route) is not None


def test_provision_pins_admin_key(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    rec = store.get_route(ROUTE)
    assert rec is not None
    assert rec.admin_key_id == keys.admin.public.key_id_hex
    pinned = json.loads(cast(str, rec.admin_pub_json))
    assert pinned["key_id"] == keys.admin.public.key_id_hex
    assert pinned["pk_pq"] == keys.admin.public.to_dict()["pk_pq"]


# ---------------------------------------------------------------------------
# Signed bundle format v2
# ---------------------------------------------------------------------------


def test_v1_bundle_rejected_with_typed_error(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = PeerPolicy.default(policy_id=ROUTE)
    bundle = sign_policy_bundle(pol, keys.admin, route_id=ROUTE, issued_at=NOW)
    data = bundle.to_dict()
    data["format"] = "pqenv-signed-policy-v1"
    with pytest.raises(SignedPolicyError) as ei:
        SignedPolicyBundle.from_dict(data)
    assert ei.value.code == "FORMAT_V1_REJECTED"
    with pytest.raises(SignedPolicyError) as ei2:
        SignedPolicyBundle(
            policy=pol, admin_key_id=keys.admin.key_id_hex, suite_id=bundle.suite_id,
            issued_at=NOW, reason="", route_id=ROUTE,
            sig_pq_b64=bundle.sig_pq_b64, sig_cl_b64=bundle.sig_cl_b64,
            format="pqenv-signed-policy-v1",
        )
    assert ei2.value.code == "FORMAT_V1_REJECTED"


def test_sign_requires_route_id_and_matching_policy_id(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = PeerPolicy.default(policy_id=ROUTE)
    with pytest.raises(TypeError):
        sign_policy_bundle(pol, keys.admin, issued_at=NOW)  # type: ignore[call-arg]
    with pytest.raises(SignedPolicyError) as ei:
        sign_policy_bundle(PeerPolicy.default(policy_id="other"), keys.admin, route_id=ROUTE, issued_at=NOW)
    assert ei.value.code == "POLICY_ID_MISMATCH"


def test_issued_at_u64_bounds_typed_not_struct_error(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = PeerPolicy.default(policy_id=ROUTE)
    with pytest.raises(SignedPolicyError) as ei:
        sign_policy_bundle(pol, keys.admin, route_id=ROUTE, issued_at=2**64)
    assert ei.value.code == "BAD_ISSUED_AT"
    with pytest.raises(SignedPolicyError):
        sign_policy_bundle(pol, keys.admin, route_id=ROUTE, issued_at=-1)
    bundle = sign_policy_bundle(pol, keys.admin, route_id=ROUTE, issued_at=NOW)
    data = bundle.to_dict()
    data["issued_at"] = 2**64
    with pytest.raises(SignedPolicyError) as ei3:
        SignedPolicyBundle.from_dict(data)
    assert ei3.value.code == "BAD_ISSUED_AT"


def test_reason_bounds_enforced(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = PeerPolicy.default(policy_id=ROUTE)
    with pytest.raises(SignedPolicyError) as ei:
        sign_policy_bundle(pol, keys.admin, route_id=ROUTE, reason="x" * 257, issued_at=NOW)
    assert ei.value.code == "BAD_REASON"
    with pytest.raises(SignedPolicyError):
        sign_policy_bundle(pol, keys.admin, route_id=ROUTE, reason="bad\nreason", issued_at=NOW)


def test_verify_rejects_cross_route_bundle(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = PeerPolicy.default(policy_id=ROUTE)
    bundle = sign_policy_bundle(pol, keys.admin, route_id=ROUTE, issued_at=NOW)
    with pytest.raises(SignedPolicyError) as ei:
        verify_policy_bundle(bundle, keys.admin.public, route_id=ROUTE_B)
    assert ei.value.code == "ROUTE_MISMATCH"
    # correct route verifies
    assert verify_policy_bundle(bundle, keys.admin.public, route_id=ROUTE).epoch == 1


def test_verify_strict_current_epoch_rejects_equal_and_older(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol2 = make_policy(ROUTE, 2)
    bundle = sign_policy_bundle(pol2, keys.admin, route_id=ROUTE, issued_at=NOW)
    with pytest.raises(SignedPolicyError) as ei:
        verify_policy_bundle(bundle, keys.admin.public, route_id=ROUTE, current_epoch=2)
    assert ei.value.code == "EPOCH_ROLLBACK"
    with pytest.raises(SignedPolicyError):
        verify_policy_bundle(bundle, keys.admin.public, route_id=ROUTE, current_epoch=5)
    assert verify_policy_bundle(bundle, keys.admin.public, route_id=ROUTE, current_epoch=1).epoch == 2
    # legacy min_epoch keeps its original '<' semantics
    with pytest.raises(SignedPolicyError):
        verify_policy_bundle(bundle, keys.admin.public, route_id=ROUTE, min_epoch=3)


def test_verify_issued_at_freshness_window(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = PeerPolicy.default(policy_id=ROUTE)
    stale = sign_policy_bundle(pol, keys.admin, route_id=ROUTE, issued_at=NOW - 10_000)
    with pytest.raises(SignedPolicyError) as ei:
        verify_policy_bundle(stale, keys.admin.public, route_id=ROUTE, now_utc=NOW, max_clock_skew=300)
    assert ei.value.code == "STALE_ISSUED_AT"
    future = sign_policy_bundle(pol, keys.admin, route_id=ROUTE, issued_at=NOW + 10_000)
    with pytest.raises(SignedPolicyError) as ei2:
        verify_policy_bundle(future, keys.admin.public, route_id=ROUTE, now_utc=NOW, max_clock_skew=300)
    assert ei2.value.code == "FUTURE_ISSUED_AT"
    ok = sign_policy_bundle(pol, keys.admin, route_id=ROUTE, issued_at=NOW)
    assert verify_policy_bundle(ok, keys.admin.public, route_id=ROUTE, now_utc=NOW + 300, max_clock_skew=300)


def test_bundle_tamper_detected(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = PeerPolicy.default(policy_id=ROUTE)
    bundle = sign_policy_bundle(pol, keys.admin, route_id=ROUTE, issued_at=NOW)
    data = bundle.to_dict()
    data["policy"]["epoch"] = 99
    tampered = SignedPolicyBundle.from_dict(data)
    with pytest.raises(AuthenticationError):
        verify_policy_bundle(tampered, keys.admin.public, route_id=ROUTE)


# ---------------------------------------------------------------------------
# Store-pinned admin verification and audit-on-reject
# ---------------------------------------------------------------------------


def test_attacker_key_bundle_rejected_and_audited(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    evil_policy = make_policy(ROUTE, 2, revoked=frozenset())
    evil = sign_policy_bundle(evil_policy, keys.attacker, route_id=ROUTE, reason="evil", issued_at=NOW + 10)
    before = len(rejected_events(store, ROUTE))
    with pytest.raises(AuthenticationError):
        store.apply_signed_policy(ROUTE, evil, now_utc=NOW + 11)
    after = rejected_events(store, ROUTE)
    assert len(after) == before + 1
    assert after[-1].detail_hash == hash_detail("BUNDLE_AUTH_FAILED")
    # route policy untouched
    assert route_record(store, ROUTE).active_epoch == 1
    assert store.audit.verify_chain().valid


def test_legacy_admin_pub_is_mismatch_check_only(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    pol2 = make_policy(ROUTE, 2)
    bundle = sign_policy_bundle(pol2, keys.admin, route_id=ROUTE, issued_at=NOW + 10)
    # wrong legacy key -> audited rejection, never a trust anchor
    with pytest.raises(PolicyViolationError):
        store.apply_signed_policy(ROUTE, bundle, keys.attacker.public, now_utc=NOW + 11)
    assert rejected_events(store, ROUTE)[-1].detail_hash == hash_detail("ADMIN_KEY_MISMATCH")
    assert route_record(store, ROUTE).active_epoch == 1
    # correct legacy key still works (deprecated compatibility path)
    applied = store.apply_signed_policy(ROUTE, bundle, keys.admin.public, now_utc=NOW + 12)
    assert applied.epoch == 2


def test_cross_route_bundle_replay_rejected_and_audited(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys, route=ROUTE)
    provision(store, keys, route=ROUTE_B, admin=keys.admin_b.public)
    pol_a2 = make_policy(ROUTE, 2)
    bundle_a = sign_policy_bundle(pol_a2, keys.admin, route_id=ROUTE, issued_at=NOW + 10)
    before = len(rejected_events(store, ROUTE_B))
    with pytest.raises(SignedPolicyError) as ei:
        store.apply_signed_policy(ROUTE_B, bundle_a, now_utc=NOW + 11)
    assert ei.value.code == "ROUTE_MISMATCH"
    assert len(rejected_events(store, ROUTE_B)) == before + 1
    assert route_record(store, ROUTE_B).active_epoch == 1


def test_policy_id_continuity_enforced_at_store(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    # white-box: corrupt the stored policy_id directly in the DB (simulates a crafted store state)
    conn = sql(store)
    rogue = PeerPolicy.default(policy_id="attacker-controlled-id")
    conn.execute("UPDATE routes SET policy_json = ? WHERE route_id = ?", (rogue.to_json(), ROUTE))
    conn.commit()
    conn.close()
    pol2 = make_policy(ROUTE, 2)
    bundle = sign_policy_bundle(pol2, keys.admin, route_id=ROUTE, issued_at=NOW + 10)
    with pytest.raises(PolicyViolationError):
        store.apply_signed_policy(ROUTE, bundle, now_utc=NOW + 11)
    assert rejected_events(store, ROUTE)[-1].detail_hash == hash_detail("POLICY_ID_CHANGE")


def test_epoch_replay_and_rollback_rejected_with_single_audit_event(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    pol2 = make_policy(ROUTE, 2)
    bundle = sign_policy_bundle(pol2, keys.admin, route_id=ROUTE, issued_at=NOW + 10)
    store.apply_signed_policy(ROUTE, bundle, now_utc=NOW + 11)
    assert route_record(store, ROUTE).active_epoch == 2
    before = len(rejected_events(store, ROUTE))
    # replay of the same bundle
    with pytest.raises(SignedPolicyError) as ei:
        store.apply_signed_policy(ROUTE, bundle, now_utc=NOW + 12)
    assert ei.value.code == "EPOCH_ROLLBACK"
    # older epoch bundle
    old = sign_policy_bundle(make_policy(ROUTE, 1), keys.admin, route_id=ROUTE, issued_at=NOW + 13)
    with pytest.raises(SignedPolicyError):
        store.apply_signed_policy(ROUTE, old, now_utc=NOW + 14)
    after = rejected_events(store, ROUTE)
    assert len(after) == before + 2  # exactly one event per rejection
    assert route_record(store, ROUTE).active_epoch == 2


def test_tombstone_drop_and_suite_resurrection_rejected(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    key_k = "ab" * 32
    pol2 = make_policy(ROUTE, 2, revoked=frozenset({key_k}))
    store.apply_signed_policy(
        ROUTE, sign_policy_bundle(pol2, keys.admin, route_id=ROUTE, issued_at=NOW + 10), now_utc=NOW + 11
    )
    # epoch 3 drops the revocation tombstone
    drop = make_policy(ROUTE, 3, revoked=frozenset())
    with pytest.raises(PolicyViolationError):
        store.apply_signed_policy(
            ROUTE, sign_policy_bundle(drop, keys.admin, route_id=ROUTE, issued_at=NOW + 20), now_utc=NOW + 21
        )
    assert rejected_events(store, ROUTE)[-1].detail_hash == hash_detail("TOMBSTONE_DROP")
    # retire suite 1 at epoch 3 (valid), then try to resurrect it at epoch 4
    pol3 = make_policy(ROUTE, 3, allowed=ALL_SUITES - {SUITE_1}, retired=frozenset({SUITE_1}), revoked=frozenset({key_k}))
    store.apply_signed_policy(
        ROUTE, sign_policy_bundle(pol3, keys.admin, route_id=ROUTE, issued_at=NOW + 30), now_utc=NOW + 31
    )
    resurrect = make_policy(ROUTE, 4, allowed=ALL_SUITES, retired=frozenset(), revoked=frozenset({key_k}))
    with pytest.raises(PolicyViolationError):
        store.apply_signed_policy(
            ROUTE, sign_policy_bundle(resurrect, keys.admin, route_id=ROUTE, issued_at=NOW + 40), now_utc=NOW + 41
        )
    assert rejected_events(store, ROUTE)[-1].detail_hash == hash_detail("SUITE_RESURRECTION")
    assert route_record(store, ROUTE).active_epoch == 3


def test_revoked_admin_key_rejected(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    pol2 = make_policy(ROUTE, 2, revoked=frozenset({keys.admin.key_id_hex}))
    store.apply_signed_policy(
        ROUTE, sign_policy_bundle(pol2, keys.admin, route_id=ROUTE, issued_at=NOW + 10), now_utc=NOW + 11
    )
    pol3 = make_policy(ROUTE, 3, revoked=frozenset({keys.admin.key_id_hex}))
    with pytest.raises(PolicyViolationError):
        store.apply_signed_policy(
            ROUTE, sign_policy_bundle(pol3, keys.admin, route_id=ROUTE, issued_at=NOW + 20), now_utc=NOW + 21
        )
    assert rejected_events(store, ROUTE)[-1].detail_hash == hash_detail("ADMIN_KEY_REVOKED")
    assert route_record(store, ROUTE).active_epoch == 2


def test_stale_and_future_bundle_rejected_at_store_with_audit(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    stale = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW - 10_000)
    with pytest.raises(SignedPolicyError) as ei:
        store.apply_signed_policy(ROUTE, stale, now_utc=NOW)
    assert ei.value.code == "STALE_ISSUED_AT"
    future = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW + 10_000)
    with pytest.raises(SignedPolicyError) as ei2:
        store.apply_signed_policy(ROUTE, future, now_utc=NOW)
    assert ei2.value.code == "FUTURE_ISSUED_AT"
    codes = [e.detail_hash for e in rejected_events(store, ROUTE)]
    assert codes == [hash_detail("STALE_ISSUED_AT"), hash_detail("FUTURE_ISSUED_AT")]


def test_context_mismatch_rejected_with_audit(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    pol2 = make_policy(ROUTE, 2, required_context="wrong-context")
    with pytest.raises(PolicyViolationError):
        store.apply_signed_policy(
            ROUTE, sign_policy_bundle(pol2, keys.admin, route_id=ROUTE, issued_at=NOW + 10), now_utc=NOW + 11
        )
    assert rejected_events(store, ROUTE)[-1].detail_hash == hash_detail("CONTEXT_MISMATCH")


def test_every_rejection_path_persists_exactly_one_event(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """Each rejection path appends exactly one REJECTED event, chain stays valid."""
    provision(store, keys)
    provision(store, keys, route=ROUTE_B, admin=keys.admin_b.public)

    def count() -> int:
        return len(rejected_events(store, ROUTE)) + len(rejected_events(store, ROUTE_B))

    scenarios: list[tuple[Callable[[], None], str, str]] = []

    # 1. bad bundle type
    def s1() -> None:
        with pytest.raises(AdmissionError):
            store.apply_signed_policy(ROUTE, {"not": "a bundle"}, now_utc=NOW + 1)  # type: ignore[arg-type]
    scenarios.append((s1, "BAD_BUNDLE_TYPE", ROUTE))

    # 2. attacker-signed bundle
    def s2() -> None:
        evil = sign_policy_bundle(make_policy(ROUTE, 2), keys.attacker, route_id=ROUTE, issued_at=NOW + 2)
        with pytest.raises(AuthenticationError):
            store.apply_signed_policy(ROUTE, evil, now_utc=NOW + 3)
    scenarios.append((s2, "BUNDLE_AUTH_FAILED", ROUTE))

    # 3. legacy admin mismatch
    def s3() -> None:
        b = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW + 4)
        with pytest.raises(PolicyViolationError):
            store.apply_signed_policy(ROUTE, b, keys.attacker.public, now_utc=NOW + 5)
    scenarios.append((s3, "ADMIN_KEY_MISMATCH", ROUTE))

    # 4. cross-route replay
    def s4() -> None:
        b = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW + 6)
        with pytest.raises(SignedPolicyError):
            store.apply_signed_policy(ROUTE_B, b, now_utc=NOW + 7)
    scenarios.append((s4, "ROUTE_MISMATCH", ROUTE_B))

    # 5. stale issued_at
    def s5() -> None:
        b = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW - 10_000)
        with pytest.raises(SignedPolicyError):
            store.apply_signed_policy(ROUTE, b, now_utc=NOW + 8)
    scenarios.append((s5, "STALE_ISSUED_AT", ROUTE))

    for fn, code, route in scenarios:
        before = count()
        fn()
        after_events = rejected_events(store, route)
        assert len(rejected_events(store, ROUTE)) + len(rejected_events(store, ROUTE_B)) == before + 1, code
        assert after_events[-1].detail_hash == hash_detail(code), code

    # 6. epoch replay after a successful update
    good = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW + 20)
    store.apply_signed_policy(ROUTE, good, now_utc=NOW + 21)
    before = count()
    with pytest.raises(SignedPolicyError):
        store.apply_signed_policy(ROUTE, good, now_utc=NOW + 22)
    assert count() == before + 1
    assert rejected_events(store, ROUTE)[-1].detail_hash == hash_detail("EPOCH_ROLLBACK")

    assert store.audit.verify_chain().valid


# ---------------------------------------------------------------------------
# Kill switch and policy/archive semantics
# ---------------------------------------------------------------------------


def test_kill_switch_defaults_to_no_archive_read(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    ks = emergency_kill_switch(pol, SUITE_1, keys.admin, route_id=ROUTE, reason="broken", issued_at=NOW + 10)
    assert ks.policy.archived_read_suites == frozenset()
    applied = store.apply_signed_policy(ROUTE, ks, now_utc=NOW + 11)
    assert SUITE_1 in applied.retired_suites
    # retired suite refused in BOTH modes by default
    with pytest.raises(PolicyViolationError):
        applied.check_open(SUITE_1, keys.alice.key_id_hex, keys.bob.key_id_hex, CONTEXT.encode(), archive_read=False)
    with pytest.raises(PolicyViolationError):
        applied.check_open(SUITE_1, keys.alice.key_id_hex, keys.bob.key_id_hex, CONTEXT.encode(), archive_read=True)


def test_kill_switch_explicit_archive_opt_in(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    ks = emergency_kill_switch(
        pol, SUITE_1, keys.admin, route_id=ROUTE, reason="broken",
        allow_archive_read=True, issued_at=NOW + 10,
    )
    applied = store.apply_signed_policy(ROUTE, ks, now_utc=NOW + 11)
    decision = applied.check_open(
        SUITE_1, keys.alice.key_id_hex, keys.bob.key_id_hex, CONTEXT.encode(), archive_read=True
    )
    assert decision.allowed and decision.warning is not None
    with pytest.raises(PolicyViolationError):
        applied.check_open(SUITE_1, keys.alice.key_id_hex, keys.bob.key_id_hex, CONTEXT.encode(), archive_read=False)


def test_kill_switch_requires_route_id(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = PeerPolicy.default(policy_id=ROUTE)
    with pytest.raises(TypeError):
        emergency_kill_switch(pol, SUITE_1, keys.admin, reason="x", issued_at=NOW)  # type: ignore[call-arg]


def test_required_context_enforced_in_archive_read(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """archive_read no longer bypasses required_context."""
    pol = make_policy(ROUTE, 1, required_context=CONTEXT)
    with pytest.raises(PolicyViolationError):
        pol.check_open(SUITE_1, keys.alice.key_id_hex, keys.bob.key_id_hex, b"WRONG", archive_read=True)
    with pytest.raises(PolicyViolationError):
        pol.check_open(SUITE_1, keys.alice.key_id_hex, keys.bob.key_id_hex, b"WRONG", archive_read=False)
    assert pol.check_open(SUITE_1, keys.alice.key_id_hex, keys.bob.key_id_hex, CONTEXT.encode(), archive_read=True).allowed


def test_required_context_enforced_in_archive_read_at_envelope_level(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """Envelope-level proof: archive_read=True cannot open a context-mismatched envelope."""
    loose = PeerPolicy.default(policy_id=ROUTE)  # no required_context
    env = seal(keys, loose, plaintext=b"secret", context=CONTEXT)
    strict = make_policy(ROUTE, 1, required_context="other-context")
    with pytest.raises(PolicyViolationError):
        open_envelope(
            env, recipient=keys.bob, sender=keys.alice.public,
            policy=strict, archive_read=True,
        )
    # sanity: the same envelope opens under the loose policy with explicit policy passed
    pt, _ = open_envelope(env, recipient=keys.bob, sender=keys.alice.public, policy=loose)
    assert pt == b"secret"


def test_dropped_suite_readdition_allowed_retired_sticky(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """D4 clarified semantics: only retired_suites/revoked_key_ids are irreversible.

    Re-adding a merely DROPPED (never retired) suite is allowed (crypto agility);
    re-adding a RETIRED suite is rejected (tombstone).
    """
    provision(store, keys)
    # epoch 2: drop suite 4 from allowed WITHOUT retiring it
    pol2 = make_policy(ROUTE, 2, allowed=ALL_SUITES - {SUITE_4})
    store.apply_signed_policy(
        ROUTE, sign_policy_bundle(pol2, keys.admin, route_id=ROUTE, issued_at=NOW + 10), now_utc=NOW + 11
    )
    # epoch 3: re-add the dropped suite -> ACCEPTED (documented crypto agility)
    pol3 = make_policy(ROUTE, 3, allowed=ALL_SUITES)
    applied = store.apply_signed_policy(
        ROUTE, sign_policy_bundle(pol3, keys.admin, route_id=ROUTE, issued_at=NOW + 20), now_utc=NOW + 21
    )
    assert applied.epoch == 3 and SUITE_4 in applied.allowed_suites
    # epoch 4: retire suite 1 (sticky tombstone)
    pol4 = make_policy(ROUTE, 4, allowed=ALL_SUITES - {SUITE_1}, retired=frozenset({SUITE_1}))
    store.apply_signed_policy(
        ROUTE, sign_policy_bundle(pol4, keys.admin, route_id=ROUTE, issued_at=NOW + 30), now_utc=NOW + 31
    )
    # epoch 5: try to resurrect retired suite 1 -> rejected
    pol5 = make_policy(ROUTE, 5, allowed=ALL_SUITES, retired=frozenset())
    with pytest.raises(PolicyViolationError):
        store.apply_signed_policy(
            ROUTE, sign_policy_bundle(pol5, keys.admin, route_id=ROUTE, issued_at=NOW + 40), now_utc=NOW + 41
        )
    assert route_record(store, ROUTE).active_epoch == 4


# ---------------------------------------------------------------------------
# Authenticated dedup identity
# ---------------------------------------------------------------------------


def test_dedup_exclusively_on_full_header_hash(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    env = seal(keys, pol)
    header_hash = inspect_envelope(env).header_hash.hex()
    assert len(header_hash) == 64
    r1 = store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public,
                          msg_id_hex="caller-id-1", now_utc=NOW + 1)
    r2 = store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public,
                          msg_id_hex="caller-id-2", now_utc=NOW + 2)
    r3 = store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public,
                          msg_id_hex=header_hash, now_utc=NOW + 3)  # even the "right" caller id
    assert r1.outcome == AdmissionOutcome.ACCEPTED
    assert r2.outcome == AdmissionOutcome.DUPLICATE
    assert r3.outcome == AdmissionOutcome.DUPLICATE
    assert r1.msg_id_hex == header_hash and r2.msg_id_hex == header_hash
    inbox = store.poll_inbox(ROUTE)
    assert len(inbox) == 1 and inbox[0].msg_id_hex == header_hash
    # audit identity is the header hash, never the caller value
    admit_events = [e for e in store.audit.list_events(ROUTE, limit=100) if e.action == "ADMIT"]
    assert all(e.msg_id_hex == header_hash for e in admit_events)


def test_caller_msg_id_never_reaches_inbox_or_audit(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    env = seal(keys, pol)
    forged = "FORGED seq=99 outcome=ACCEPTED admin=root"
    res = store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public,
                            msg_id_hex=forged, now_utc=NOW + 1)
    assert res.outcome == AdmissionOutcome.ACCEPTED
    assert res.msg_id_hex != forged
    inbox = store.poll_inbox(ROUTE)
    assert forged not in [r.msg_id_hex for r in inbox]
    assert all(forged not in e.msg_id_hex for e in store.audit.list_events(ROUTE, limit=100))


def test_caller_msg_id_validation_typed(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    env = seal(keys, pol)
    with pytest.raises(AdmissionError):
        store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public,
                          msg_id_hex="   ", now_utc=NOW + 1)
    with pytest.raises(AdmissionError):
        store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public,
                          msg_id_hex="x" * 129, now_utc=NOW + 1)
    with pytest.raises(AdmissionError):
        store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public,
                          msg_id_hex="bad\nid", now_utc=NOW + 1)
    # arbitrary in-bounds text is accepted but IGNORED (outcome unchanged)
    res = store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public,
                            msg_id_hex="not-hex-at-all!!", now_utc=NOW + 1)
    assert res.outcome == AdmissionOutcome.ACCEPTED


def test_reseal_same_plaintext_is_new_message_ciphertext_scoped(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """D3 documented semantics: PQEV1 dedup is ciphertext-scoped (re-seal = new message)."""
    pol = provision(store, keys)
    env1 = seal(keys, pol, plaintext=b"same plaintext")
    env2 = seal(keys, pol, plaintext=b"same plaintext")
    assert inspect_envelope(env1).header_hash != inspect_envelope(env2).header_hash
    r1 = store.admit_bytes(ROUTE, env1, recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=NOW + 1)
    r2 = store.admit_bytes(ROUTE, env2, recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=NOW + 2)
    assert r1.outcome == AdmissionOutcome.ACCEPTED
    assert r2.outcome == AdmissionOutcome.ACCEPTED  # new ciphertext => new message (documented)
    assert len(store.poll_inbox(ROUTE)) == 2


def test_caller_msg_id_cannot_squat_or_force_conflict(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """Caller ids cannot pre-register or collide with dedup identity."""
    pol = provision(store, keys)
    env1 = seal(keys, pol, plaintext=b"one")
    env2 = seal(keys, pol, plaintext=b"two")
    h1 = inspect_envelope(env1).header_hash.hex()
    h2 = inspect_envelope(env2).header_hash.hex()
    # attacker tries to squat victim's future dedup id with their own caller id
    r1 = store.admit_bytes(ROUTE, env2, recipient_key=keys.bob, sender_pub=keys.alice.public,
                          msg_id_hex=h1, now_utc=NOW + 1)
    assert r1.outcome == AdmissionOutcome.ACCEPTED
    assert r1.msg_id_hex == h2  # identity comes from the ciphertext, not the caller
    # victim's envelope admits cleanly under its own hash; replay is DUPLICATE
    r2 = store.admit_bytes(ROUTE, env1, recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=NOW + 2)
    assert r2.outcome == AdmissionOutcome.ACCEPTED and r2.msg_id_hex == h1
    r3 = store.admit_bytes(ROUTE, env1, recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=NOW + 3)
    assert r3.outcome == AdmissionOutcome.DUPLICATE
    assert store.list_quarantine(ROUTE) == []


# ---------------------------------------------------------------------------
# Audit integrity
# ---------------------------------------------------------------------------


def test_head_checkpoint_maintained_and_verified(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    pol = route_record(store, ROUTE).policy
    env = seal(keys, pol)
    store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=NOW + 1)
    conn = sql(store)
    head = conn.execute("SELECT seq, head_hash FROM audit_head WHERE id = 1").fetchone()
    tail = conn.execute("SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
    conn.close()
    assert head["seq"] == tail["seq"] and head["head_hash"] == tail["entry_hash"]
    status = store.audit.verify_chain()
    assert status.valid and status.head_seq == head["seq"] and status.head_hash == head["head_hash"]


def test_tail_delete_detected_by_head_checkpoint(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    conn = sql(store)
    conn.execute("DELETE FROM audit_events WHERE seq = (SELECT MAX(seq) FROM audit_events)")
    conn.commit()
    conn.close()
    status = store.audit.verify_chain()
    assert not status.valid
    assert "checkpoint" in (status.error or "") or "truncation" in (status.error or "")


def test_tail_delete_laundering_append_detected(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """next_seq derives from the head checkpoint, so a post-delete
    append leaves a gap instead of laundering the truncation."""
    provision(store, keys)
    conn = sql(store)
    conn.execute("DELETE FROM audit_events WHERE seq = (SELECT MAX(seq) FROM audit_events)")
    conn.commit()
    conn.close()
    # legitimate append after the deletion
    store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 5)
    status = store.audit.verify_chain()
    assert not status.valid
    assert "gap" in (status.error or "").lower() or "checkpoint" in (status.error or "")


def test_head_checkpoint_row_removal_fail_closed(store: AdmissionStore, keys: SimpleNamespace) -> None:
    provision(store, keys)
    conn = sql(store)
    conn.execute("DELETE FROM audit_head")
    conn.commit()
    conn.close()
    status = store.audit.verify_chain()
    assert not status.valid
    with pytest.raises(AuditIntegrityError):
        store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 5)


def test_numeric_type_confusion_rejected(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """REAL storage class in numeric columns is invalid, not 'valid'."""
    provision(store, keys)
    conn = sql(store)
    conn.execute("UPDATE audit_events SET epoch = epoch + 0.5 WHERE seq = 1")
    conn.commit()
    typeof = conn.execute("SELECT typeof(epoch) AS t FROM audit_events WHERE seq = 1").fetchone()["t"]
    conn.close()
    assert typeof == "real"
    status = store.audit.verify_chain()
    assert not status.valid
    assert "storage class" in (status.error or "")
    with pytest.raises(AuditIntegrityError):
        store.audit.verify_chain(raise_on_error=True)


def test_text_type_confusion_no_raw_value_error(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """TEXT in a numeric column maps to invalid/AuditIntegrityError."""
    provision(store, keys)
    conn = sql(store)
    conn.execute("UPDATE audit_events SET epoch = 'abc' WHERE seq = 1")
    conn.execute("UPDATE audit_events SET ts_utc = ts_utc + 0.5 WHERE seq = 1")
    conn.commit()
    conn.close()
    status = store.audit.verify_chain()  # must not raise ValueError
    assert not status.valid
    with pytest.raises(AuditIntegrityError):
        store.audit.verify_chain(raise_on_error=True)


def test_full_chain_rewrite_residual_risk_documented(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """D5 residual risk (documented, NOT solved): a determined DB writer who rewrites the
    chain AND the in-DB head checkpoint consistently still verifies. An external
    signed/witnessed head anchor remains a production deployment requirement."""
    provision(store, keys)
    conn = sql(store)
    rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
    assert rows, "expected at least the PROVISION_ROUTE event"
    prev = GENESIS_PREV_HASH
    for row in rows:
        forged_hash = compute_audit_entry_hash(
            seq=row["seq"], ts_utc=row["ts_utc"], route_id=row["route_id"],
            action=row["action"], outcome="FORGED", epoch=row["epoch"],
            msg_id_hex=row["msg_id_hex"], suite_id=row["suite_id"],
            detail_hash=row["detail_hash"], prev_hash=prev,
        )
        conn.execute(
            "UPDATE audit_events SET outcome = 'FORGED', prev_hash = ?, entry_hash = ? WHERE seq = ?",
            (prev, forged_hash, row["seq"]),
        )
        prev = forged_hash
    conn.execute("UPDATE audit_head SET seq = ?, head_hash = ? WHERE id = 1", (rows[-1]["seq"], prev))
    conn.commit()
    conn.close()
    status = store.audit.verify_chain()
    assert status.valid is True  # residual risk confirmed: in-DB checks alone insufficient


def test_route_id_no_silent_truncation(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """Canonical route-id rule everywhere; overlong ids rejected."""
    long_route = "r" * 128
    provision(store, keys, route=long_route)
    store.audit.append_event(long_route, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 1)
    events = store.audit.list_events(long_route)
    assert events and all(e.route_id == long_route for e in events)
    with pytest.raises(PolicyViolationError):
        provision(store, keys, route="r" * 129)
    with pytest.raises(AuditInputError):
        store.audit.append_event("r" * 129, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 2)
    with pytest.raises(AuditInputError):
        store.audit.list_events("r" * 129)


def test_audit_tokens_and_buckets_rejected_not_truncated(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """Overlong/empty tokens and counter buckets are typed rejections."""
    provision(store, keys)
    with pytest.raises(AuditInputError):
        store.audit.append_event(ROUTE, "A" * 65, "ACCEPTED", epoch=1, ts_utc=NOW + 1)
    with pytest.raises(AuditInputError):
        store.audit.append_event(ROUTE, "ADMIT", "O" * 65, epoch=1, ts_utc=NOW + 1)
    with pytest.raises(AuditInputError):
        store.audit.append_event(ROUTE, "", "ACCEPTED", epoch=1, ts_utc=NOW + 1)
    # counter buckets: two distinct 65-char names must NOT merge into one truncated bucket
    with pytest.raises(AuditInputError):
        store.audit.increment_invalid(ROUTE, "B" * 65, ts_utc=NOW + 1)
    with pytest.raises(AuditInputError):
        store.audit.increment_invalid(ROUTE, "C" * 65, ts_utc=NOW + 1)
    with pytest.raises(AuditInputError):
        store.audit.increment_invalid(ROUTE, "   ", ts_utc=NOW + 1)
    assert store.audit.list_invalid_counters(ROUTE) == []
    # bounded msg_id metadata
    with pytest.raises(AuditInputError):
        store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, msg_id_hex="m" * 129, ts_utc=NOW + 1)
    store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, msg_id_hex="m" * 128, ts_utc=NOW + 1)


def test_store_busy_error_is_typed_and_retryable(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """Lock contention maps to StoreBusyError, not raw OperationalError."""
    provision(store, keys)
    other = sqlite3.connect(store._db_path, isolation_level=None)  # noqa: SLF001
    other.execute("BEGIN IMMEDIATE")
    store._conn.execute("PRAGMA busy_timeout=100")  # noqa: SLF001 - shorten wait for test speed
    try:
        with pytest.raises(StoreBusyError):
            store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 1)
    finally:
        other.execute("ROLLBACK")
        other.close()
    # retryable: the store recovers once the lock is released
    seq = store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 2)
    assert seq >= 1
    assert store.audit.verify_chain().valid


def test_stale_transaction_rollback_recovery(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """A connection left inside a transaction is recovered explicitly."""
    provision(store, keys)
    store._conn.execute("BEGIN")  # noqa: SLF001 - simulate the stuck-transaction aftermath
    assert store._conn.in_transaction  # noqa: SLF001
    seq = store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 1)
    assert seq >= 1
    assert not store._conn.in_transaction  # noqa: SLF001
    assert store.audit.verify_chain().valid


# ---------------------------------------------------------------------------
# Explicit-policy seal/open convention (policy is mandatory)
# ---------------------------------------------------------------------------


def test_seal_open_roundtrip_with_explicit_policy(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    env = seal(keys, pol, plaintext=b"roundtrip")
    pt, info = open_envelope(env, recipient=keys.bob, sender=keys.alice.public, policy=pol)
    assert pt == b"roundtrip"
    assert info.header_hash.hex() == inspect_envelope(env).header_hash.hex()


def test_retired_suite_refused_at_seal_and_open_with_explicit_policy(store: AdmissionStore, keys: SimpleNamespace) -> None:
    pol = provision(store, keys)
    retired = pol.retire_suite(SUITE_1)
    with pytest.raises(PolicyViolationError):
        seal(keys, retired)
    env = seal(keys, pol)
    with pytest.raises(PolicyViolationError):
        open_envelope(env, recipient=keys.bob, sender=keys.alice.public, policy=retired)
    # admission path enforces the live DB policy as well
    store.apply_signed_policy(
        ROUTE,
        sign_policy_bundle(retired, keys.admin, route_id=ROUTE, issued_at=NOW + 10),
        now_utc=NOW + 11,
    )
    res = store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=NOW + 12)
    assert res.outcome == AdmissionOutcome.INVALID and res.reason == "POLICY_VIOLATION"


# ---------------------------------------------------------------------------
# Admin-pin binding, audit checkpoint, routes integrity, quota, encoding and
# strict-parsing regression tests (+ documented trust boundary)
# ---------------------------------------------------------------------------


def test_provision_binding_event_chained_and_legit_governance_works(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """F1: provisioning anchors the admin pin in the hash chain; legit governance still works."""
    provision(store, keys)
    rec = route_record(store, ROUTE)
    assert rec.provision_policy_hash is not None
    events = store.audit.list_events(ROUTE, limit=100)
    prov = [e for e in events if e.action == "PROVISION_ROUTE"]
    assert len(prov) == 1
    kid = rec.admin_key_id
    pub_json = rec.admin_pub_json
    pph = rec.provision_policy_hash
    assert kid is not None and pub_json is not None and pph is not None
    expected = compute_admin_pin_binding(ROUTE, kid, pub_json, pph)
    assert prov[0].detail_hash == expected
    # the chained digest is the binding digest, not the plain epoch-1 policy hash
    assert prov[0].detail_hash != pph
    # legitimate admin governance still applies cleanly (binding check passes)
    pol2 = make_policy(ROUTE, 2)
    applied = store.apply_signed_policy(
        ROUTE, sign_policy_bundle(pol2, keys.admin, route_id=ROUTE, issued_at=NOW + 10), now_utc=NOW + 11
    )
    assert applied.epoch == 2
    assert store.audit.verify_chain().valid


def test_admin_pin_full_swap_detected_and_audited(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """F1 (P2): a simple routes-table pin swap (chain untouched) is detected, audited, blocked.

    verify_chain itself must ALSO report invalid (no more false
    VALID for monitoring) and raise typed AuditIntegrityError with raise_on_error=True.
    """
    provision(store, keys)
    conn = sql(store)
    conn.execute(
        "UPDATE routes SET admin_key_id = ?, admin_pub_json = ? WHERE route_id = ?",
        (keys.attacker.public.key_id_hex, json.dumps(keys.attacker.public.to_dict()), ROUTE),
    )
    conn.commit()
    conn.close()
    evil = sign_policy_bundle(make_policy(ROUTE, 2), keys.attacker, route_id=ROUTE, issued_at=NOW + 10)
    before = len(rejected_events(store, ROUTE))
    with pytest.raises(AuditIntegrityError):
        store.apply_signed_policy(ROUTE, evil, now_utc=NOW + 11)
    after = rejected_events(store, ROUTE)
    assert len(after) == before + 1
    assert after[-1].detail_hash == hash_detail("ADMIN_PIN_INTEGRITY")
    assert route_record(store, ROUTE).active_epoch == 1  # takeover blocked
    # follow-up: chain verification itself now detects the swap (was false VALID before)
    status = store.audit.verify_chain()
    assert not status.valid
    assert "binding" in (status.error or "").lower()
    with pytest.raises(AuditIntegrityError):
        store.audit.verify_chain(raise_on_error=True)


def test_admin_pub_json_only_tamper_still_fails_closed(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """F1 control: admin_pub_json-only tamper (key_id intact) still fails closed, now audited.

    Follow-up: the binding cross-check in verify_chain also flags it (pubjson is a binding
    component), so monitoring sees invalid instead of false VALID.
    """
    provision(store, keys)
    conn = sql(store)
    conn.execute(
        "UPDATE routes SET admin_pub_json = ? WHERE route_id = ?",
        (json.dumps(keys.attacker.public.to_dict()), ROUTE),
    )
    conn.commit()
    conn.close()
    bundle = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW + 10)
    before = len(rejected_events(store, ROUTE))
    with pytest.raises(AuditIntegrityError):
        store.apply_signed_policy(ROUTE, bundle, now_utc=NOW + 11)
    assert len(rejected_events(store, ROUTE)) == before + 1
    assert route_record(store, ROUTE).active_epoch == 1
    status = store.audit.verify_chain()
    assert not status.valid
    assert "binding" in (status.error or "").lower()


def test_verify_chain_cross_check_flips_pin_swap_observation(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """Admin-pin swap observation: a simple routes-table pin swap used to
    leave verify_chain reporting VALID. Now it must report invalid AND apply must be
    rejected + audited — while the chain rows themselves are untouched."""
    provision(store, keys)
    conn = sql(store)
    conn.execute(
        "UPDATE routes SET admin_key_id = ?, admin_pub_json = ? WHERE route_id = ?",
        (keys.attacker.public.key_id_hex, json.dumps(keys.attacker.public.to_dict()), ROUTE),
    )
    conn.commit()
    conn.close()
    # the audit chain rows are untouched by the swap: only the routes table changed
    raw = sql(store)
    chain_rows = raw.execute("SELECT COUNT(*) AS c FROM audit_events").fetchone()["c"]
    raw.close()
    assert chain_rows == 1  # only the PROVISION_ROUTE event exists

    bundle = sign_policy_bundle(make_policy(ROUTE, 2), keys.attacker, route_id=ROUTE, issued_at=NOW + 10)
    before = len(rejected_events(store, ROUTE))
    with pytest.raises(AuditIntegrityError):
        store.apply_signed_policy(ROUTE, bundle, now_utc=NOW + 11)
    after = rejected_events(store, ROUTE)
    assert len(after) == before + 1
    assert after[-1].detail_hash == hash_detail("ADMIN_PIN_INTEGRITY")
    assert route_record(store, ROUTE).active_epoch == 1

    status = store.audit.verify_chain()
    assert not status.valid, "pin swap must make verify_chain report invalid"
    assert "binding" in (status.error or "").lower()
    with pytest.raises(AuditIntegrityError):
        store.audit.verify_chain(raise_on_error=True)


def test_legacy_row_without_binding_anchor_fails_closed(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """Rows provisioned before the admin-pin binding existed (NULL provision_policy_hash) fail closed.

    Documented legacy impact: verify_chain ALSO reports invalid
    for such rows (fail-closed), so an older database with pinned routes does not
    verify clean until reprovisioned. Rows with NULL admin columns are skipped (no usable
    pin; governance fails them with NO_PINNED_ADMIN).
    """
    provision(store, keys)
    conn = sql(store)
    conn.execute("UPDATE routes SET provision_policy_hash = NULL WHERE route_id = ?", (ROUTE,))
    conn.commit()
    conn.close()
    # read path still works (operators can inspect the row)
    assert route_record(store, ROUTE).provision_policy_hash is None
    bundle = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW + 10)
    before = len(rejected_events(store, ROUTE))
    with pytest.raises(AuditIntegrityError):
        store.apply_signed_policy(ROUTE, bundle, now_utc=NOW + 11)
    after = rejected_events(store, ROUTE)
    assert len(after) == before + 1
    assert after[-1].detail_hash == hash_detail("ADMIN_PIN_INTEGRITY")
    # documented legacy impact: chain verification fails closed too
    status = store.audit.verify_chain()
    assert not status.valid
    assert "binding" in (status.error or "").lower()
    with pytest.raises(AuditIntegrityError):
        store.audit.verify_chain(raise_on_error=True)


def test_pin_swap_plus_full_chain_rewrite_undetectable_documented(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """F1 DOCUMENTED RESIDUAL: a full consistent DB rewrite (routes row AND hash chain AND
    head checkpoint rewritten together) remains undetectable without an external
    signed/witnessed anchor. This test proves the residual explicitly; it is NOT a fix."""
    provision(store, keys)
    rec = route_record(store, ROUTE)
    pph = cast(str, rec.provision_policy_hash)
    attacker_pub_json = json.dumps(
        keys.attacker.public.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    forged_binding = compute_admin_pin_binding(
        ROUTE, keys.attacker.public.key_id_hex, attacker_pub_json, pph
    )
    conn = sql(store)
    # 1. swap the pin columns
    conn.execute(
        "UPDATE routes SET admin_key_id = ?, admin_pub_json = ? WHERE route_id = ?",
        (keys.attacker.public.key_id_hex, attacker_pub_json, ROUTE),
    )
    # 2. rewrite the chained PROVISION_ROUTE event to the attacker binding and recompute
    #    the entry hash + head checkpoint so the chain verifies consistently
    row = conn.execute("SELECT * FROM audit_events WHERE seq = 1").fetchone()
    forged_entry = compute_audit_entry_hash(
        seq=1,
        ts_utc=row["ts_utc"],
        route_id=row["route_id"],
        action=row["action"],
        outcome=row["outcome"],
        epoch=row["epoch"],
        msg_id_hex=row["msg_id_hex"],
        suite_id=row["suite_id"],
        detail_hash=forged_binding,
        prev_hash=GENESIS_PREV_HASH,
    )
    conn.execute(
        "UPDATE audit_events SET detail_hash = ?, entry_hash = ? WHERE seq = 1",
        (forged_binding, forged_entry),
    )
    conn.execute("UPDATE audit_head SET seq = 1, head_hash = ? WHERE id = 1", (forged_entry,))
    conn.commit()
    conn.close()
    status = store.audit.verify_chain()
    # residual confirmed: the full consistent rewrite verifies BOTH the hash chain and the
    # admin-pin binding cross-check (the forged chained digest matches the swapped row)
    assert status.valid is True
    store.audit.verify_chain(raise_on_error=True)  # must not raise under the consistent rewrite
    # 3. the takeover now succeeds — exactly the documented residual
    evil = sign_policy_bundle(make_policy(ROUTE, 2), keys.attacker, route_id=ROUTE, issued_at=NOW + 10)
    applied = store.apply_signed_policy(ROUTE, evil, now_utc=NOW + 11)
    assert applied.epoch == 2


def test_verify_chain_standalone_and_schema_gating(tmp_path: Path, keys: SimpleNamespace) -> None:
    """F1 follow-up: standalone AuditLedger behavior is preserved when the cross-check
    cannot apply — no routes table, pre-pinning routes schema, empty pinning schema, and
    NULL-pin rows are all skipped; an unanchored pinned row IS detected."""
    # (a) no routes table at all: prior behavior preserved
    db_a = tmp_path / "standalone_a.db"
    with AuditLedger(db_a) as ledger:
        assert ledger.append_event("r", "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW) == 1
        status = ledger.verify_chain()
        assert status.valid and status.total_events == 1
        ledger.verify_chain(raise_on_error=True)

    # (b) pre-pinning routes schema (no admin columns): cross-check skipped, still valid
    db_b = tmp_path / "standalone_b.db"
    with AuditLedger(db_b) as ledger:
        ledger.append_event("r", "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW)
        conn = sqlite3.connect(str(db_b))
        conn.execute(
            "CREATE TABLE routes (route_id TEXT PRIMARY KEY, sender_id TEXT NOT NULL, "
            "recipient_id TEXT NOT NULL, expected_context TEXT NOT NULL, status TEXT NOT NULL, "
            "active_epoch INTEGER NOT NULL, policy_json TEXT NOT NULL, updated_at INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO routes VALUES ('r', 's', 'x', 'ctx', 'ACTIVE', 1, '{}', 1)"
        )
        conn.commit()
        conn.close()
        assert ledger.verify_chain().valid

    # (c) pinning schema present but empty, and (d) NULL-pin row: skipped, still valid
    db_c = tmp_path / "standalone_c.db"
    with AuditLedger(db_c) as ledger:
        ledger.append_event("r", "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW)
        conn = sqlite3.connect(str(db_c))
        conn.execute(
            "CREATE TABLE routes (route_id TEXT PRIMARY KEY, admin_key_id TEXT, "
            "admin_pub_json TEXT, provision_policy_hash TEXT)"
        )
        conn.commit()
        conn.close()
        assert ledger.verify_chain().valid  # empty routes table
        conn = sqlite3.connect(str(db_c))
        conn.execute("INSERT INTO routes VALUES ('r-null', NULL, NULL, NULL)")
        conn.commit()
        conn.close()
        assert ledger.verify_chain().valid  # NULL-pin row carries no usable pin -> skipped

    # (e) pinned row with NO chained PROVISION_ROUTE event: detected (fail closed)
    db_e = tmp_path / "standalone_e.db"
    with AuditLedger(db_e) as ledger:
        ledger.append_event("r", "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW)
        conn = sqlite3.connect(str(db_e))
        conn.execute(
            "CREATE TABLE routes (route_id TEXT PRIMARY KEY, admin_key_id TEXT, "
            "admin_pub_json TEXT, provision_policy_hash TEXT)"
        )
        conn.execute(
            "INSERT INTO routes VALUES (?, ?, ?, ?)",
            (
                "r-forged",
                keys.admin.public.key_id_hex,
                json.dumps(keys.admin.public.to_dict()),
                "ab" * 32,
            ),
        )
        conn.commit()
        conn.close()
        status = ledger.verify_chain()
        assert not status.valid
        assert "binding" in (status.error or "").lower()
        with pytest.raises(AuditIntegrityError):
            ledger.verify_chain(raise_on_error=True)


def test_head_rollback_append_fails_closed_typed(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """F2: audit_head rollback must raise typed AuditIntegrityError, never raw IntegrityError."""
    provision(store, keys)
    for i in range(3):
        store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + i)
    rows = store.audit.list_events(limit=100)
    hash1 = rows[0].entry_hash
    conn = sql(store)
    conn.execute("UPDATE audit_head SET seq = 1, head_hash = ? WHERE id = 1", (hash1,))
    conn.commit()
    conn.close()
    with pytest.raises(AuditIntegrityError):
        store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 9)
    # explicitly: no raw sqlite3.IntegrityError may escape
    try:
        store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 10)
        raise AssertionError("append unexpectedly succeeded on a rolled-back checkpoint")
    except AuditIntegrityError:
        pass
    except sqlite3.IntegrityError as exc:  # pragma: no cover - regression tripwire
        raise AssertionError(f"raw sqlite3.IntegrityError escaped: {exc}") from exc
    assert not store.audit.verify_chain().valid


def test_head_rollback_admit_path_typed(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """F2 via the admission path: admit_bytes must surface typed AuditIntegrityError."""
    pol = provision(store, keys)
    env = seal(keys, pol)
    store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=NOW + 1)
    rows = store.audit.list_events(limit=100)
    hash1 = rows[0].entry_hash
    conn = sql(store)
    conn.execute("UPDATE audit_head SET seq = 1, head_hash = ? WHERE id = 1", (hash1,))
    conn.commit()
    conn.close()
    with pytest.raises(AuditIntegrityError):
        store.admit_bytes(
            ROUTE, seal(keys, pol, plaintext=b"p2"),
            recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=NOW + 2,
        )
    # fail-closed: the inbox insert was rolled back with the failed audit append
    assert len(store.poll_inbox(ROUTE)) == 1


def test_head_checkpoint_storage_class_and_hash_tamper_typed(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """F2: storage-class confusion or malformed hash in audit_head fails closed, typed."""
    provision(store, keys)
    conn = sql(store)
    conn.execute("UPDATE audit_head SET seq = 'abc' WHERE id = 1")
    conn.commit()
    conn.close()
    with pytest.raises(AuditIntegrityError):
        store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 1)
    conn = sql(store)
    conn.execute("UPDATE audit_head SET seq = 1, head_hash = 'xyz' WHERE id = 1")
    conn.commit()
    conn.close()
    with pytest.raises(AuditIntegrityError):
        store.audit.append_event(ROUTE, "ADMIT", "ACCEPTED", epoch=1, ts_utc=NOW + 2)


def test_routes_active_epoch_text_tamper_typed(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """F3: TEXT in routes.active_epoch surfaces typed AuditIntegrityError, not raw ValueError."""
    provision(store, keys)
    conn = sql(store)
    conn.execute("UPDATE routes SET active_epoch = 'abc' WHERE route_id = ?", (ROUTE,))
    conn.commit()
    conn.close()
    with pytest.raises(AuditIntegrityError):
        store.get_route(ROUTE)


def test_routes_active_epoch_real_tamper_fails_closed(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """F3: REAL storage class in an INTEGER column fails closed (no silent int() truncation)."""
    provision(store, keys)
    conn = sql(store)
    conn.execute("UPDATE routes SET active_epoch = 5.9 WHERE route_id = ?", (ROUTE,))
    conn.commit()
    conn.close()
    with pytest.raises(AuditIntegrityError):
        store.get_route(ROUTE)


def test_routes_policy_json_tamper_typed_and_audited(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """F3: tampered policy_json is typed on read AND audited with REJECTED on apply."""
    provision(store, keys)
    conn = sql(store)
    conn.execute(
        "UPDATE routes SET policy_json = ? WHERE route_id = ?",
        ('{"format": "pqenv-policy-v1"}', ROUTE),
    )
    conn.commit()
    conn.close()
    with pytest.raises(AuditIntegrityError):
        store.get_route(ROUTE)
    bundle = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW + 10)
    before = len(rejected_events(store, ROUTE))
    with pytest.raises(AuditIntegrityError):
        store.apply_signed_policy(ROUTE, bundle, now_utc=NOW + 11)
    after = rejected_events(store, ROUTE)
    assert len(after) == before + 1
    assert after[-1].detail_hash == hash_detail("ROUTE_RECORD_INTEGRITY")
    assert store.audit.verify_chain().valid


def test_quota_saturation_preserves_rejected_event(
    tmp_path: Path, keys: SimpleNamespace
) -> None:
    """F4: under quota saturation a policy rejection still persists a chain-linked REJECTED
    event row carrying its reason code (reserved security channel)."""
    store = AdmissionStore(tmp_path / "quota.db", max_events_per_route=2)
    try:
        provision(store, keys)
        pol = route_record(store, ROUTE).policy
        env = seal(keys, pol)
        store.admit_bytes(ROUTE, env, recipient_key=keys.bob, sender_pub=keys.alice.public, now_utc=NOW + 1)
        bundle = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW + 2)
        store.apply_signed_policy(ROUTE, bundle, now_utc=NOW + 3)  # CAS ok; ACCEPTED rolls up
        before = len(store.audit.list_events(ROUTE, limit=10000))
        with pytest.raises(SignedPolicyError) as ei:
            store.apply_signed_policy(ROUTE, bundle, now_utc=NOW + 4)
        assert ei.value.code == "EPOCH_ROLLBACK"
        events = store.audit.list_events(ROUTE, limit=10000)
        assert len(events) == before + 1  # the rejection is a real event row, not a rollup
        rejected = [e for e in events if e.outcome == "REJECTED"]
        assert rejected and rejected[-1].detail_hash == hash_detail("EPOCH_ROLLBACK")
        assert store.audit.verify_chain().valid
    finally:
        store.close()


def test_rollup_key_preserves_reason_and_reserved_channel(tmp_path: Path) -> None:
    """F4: rollup key includes detail_hash (reasons not merged); reserved channel bypasses
    the normal quota up to its bounded cap, then rolls up with the reason preserved."""
    with AuditLedger(tmp_path / "ledger.db", max_events_per_route=1) as ledger:
        assert ledger.append_event("r", "ADMIT", "ACCEPTED", epoch=1, detail_hash=hash_detail("a"), ts_utc=1) == 1
        # normal quota (1) now saturated: distinct reasons must NOT merge into one counter
        assert ledger.append_event("r", "ADMIT", "ACCEPTED", epoch=1, detail_hash=hash_detail("b"), ts_utc=2) == 0
        assert ledger.append_event("r", "ADMIT", "ACCEPTED", epoch=1, detail_hash=hash_detail("c"), ts_utc=3) == 0
        rollups = ledger.list_rollups("r")
        assert {(r.action, r.outcome, r.detail_hash) for r in rollups} == {
            ("ADMIT", "ACCEPTED", hash_detail("b")),
            ("ADMIT", "ACCEPTED", hash_detail("c")),
        }
        # reserved security channel bypasses the saturated normal quota (cap = 2 here)
        assert ledger.append_event("r", "APPLY_POLICY", "REJECTED", epoch=1,
                                   detail_hash=hash_detail("EPOCH_ROLLBACK"), ts_utc=4,
                                   security_reserved=True, max_security_events_per_route=2) == 2
        assert ledger.append_event("r", "APPLY_POLICY", "REJECTED", epoch=1,
                                   detail_hash=hash_detail("STALE_ISSUED_AT"), ts_utc=5,
                                   security_reserved=True, max_security_events_per_route=2) == 3
        # reserved channel exhausted -> rollup, but the reason code is still preserved
        assert ledger.append_event("r", "APPLY_POLICY", "REJECTED", epoch=1,
                                   detail_hash=hash_detail("BUNDLE_AUTH_FAILED"), ts_utc=6,
                                   security_reserved=True, max_security_events_per_route=2) == 0
        rollups2 = ledger.list_rollups("r")
        assert any(r.detail_hash == hash_detail("BUNDLE_AUTH_FAILED") for r in rollups2)
        assert ledger.verify_chain().valid


def test_noncanonical_b64_rejected_at_verify_and_store(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """F6: non-canonical base64url in bundle signature fields must not verify."""
    pol = PeerPolicy.default(policy_id=ROUTE)
    bundle = sign_policy_bundle(pol, keys.admin, route_id=ROUTE, issued_at=NOW)
    # control: canonical bundle verifies
    assert verify_policy_bundle(bundle, keys.admin.public, route_id=ROUTE, current_epoch=0, now_utc=NOW)

    d = bundle.to_dict()
    d["sig_pq_b64"] = d["sig_pq_b64"][:20] + "!" + d["sig_pq_b64"][20:]
    with pytest.raises(AuthenticationError):
        verify_policy_bundle(
            SignedPolicyBundle.from_dict(d), keys.admin.public, route_id=ROUTE, current_epoch=0, now_utc=NOW
        )

    d2 = bundle.to_dict()
    d2["sig_pq_b64"] = d2["sig_pq_b64"].rstrip("=")  # stripped padding (if any)
    if d2["sig_pq_b64"] != bundle.sig_pq_b64:
        with pytest.raises(AuthenticationError):
            verify_policy_bundle(
                SignedPolicyBundle.from_dict(d2), keys.admin.public, route_id=ROUTE,
                current_epoch=0, now_utc=NOW,
            )

    if bundle.sig_cl_b64:
        d3 = bundle.to_dict()
        d3["sig_cl_b64"] = d3["sig_cl_b64"][:10] + " \n" + d3["sig_cl_b64"][10:]
        with pytest.raises(AuthenticationError):
            verify_policy_bundle(
                SignedPolicyBundle.from_dict(d3), keys.admin.public, route_id=ROUTE,
                current_epoch=0, now_utc=NOW,
            )

    # re-encode check: flip a PAD bit in the final quantum of sig_cl_b64 (ends with "=="
    # for Ed25519). The decoded bytes are identical, only the text differs — lenient
    # decoders accept it, the canonical re-encode check must reject it.
    if bundle.sig_cl_b64.endswith("=="):
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        d4 = bundle.to_dict()
        sig = d4["sig_cl_b64"]
        pad_char = sig[-3]
        flipped = alphabet[alphabet.index(pad_char) ^ 1]
        assert flipped != pad_char
        d4["sig_cl_b64"] = sig[:-3] + flipped + "=="
        with pytest.raises(AuthenticationError):
            verify_policy_bundle(
                SignedPolicyBundle.from_dict(d4), keys.admin.public, route_id=ROUTE,
                current_epoch=0, now_utc=NOW,
            )

    # store path: audited BUNDLE_AUTH_FAILED rejection
    provision(store, keys)
    d5 = bundle.to_dict()
    d5["sig_pq_b64"] = d5["sig_pq_b64"][:20] + "!" + d5["sig_pq_b64"][20:]
    bad = SignedPolicyBundle.from_dict(d5)
    before = len(rejected_events(store, ROUTE))
    with pytest.raises(AuthenticationError):
        store.apply_signed_policy(ROUTE, bad, now_utc=NOW + 1)
    after = rejected_events(store, ROUTE)
    assert len(after) == before + 1
    assert after[-1].detail_hash == hash_detail("BUNDLE_AUTH_FAILED")


def test_policy_from_dict_strict_types(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """F8: PeerPolicy.from_dict rejects bool/float/str coercion and non-canonical input."""
    base = make_policy(ROUTE, 2).to_dict()

    def mutated(**changes: object) -> dict[str, object]:
        d: dict[str, object] = json.loads(json.dumps(base))
        d.update(changes)
        return d

    for bad_epoch in (2.9, "2", True, 2.0):
        with pytest.raises(PolicyViolationError):
            PeerPolicy.from_dict(mutated(epoch=bad_epoch))
    for bad_suites in (["1"], [1.5], [True], "not-a-list"):
        with pytest.raises(PolicyViolationError):
            PeerPolicy.from_dict(mutated(allowed_suites=bad_suites))
    with pytest.raises(PolicyViolationError):
        PeerPolicy.from_dict(mutated(policy_id=123))
    for bad_revoked in (["not-hex"], ["AB" * 32], [123], ["ab" * 31], "notalist"):
        with pytest.raises(PolicyViolationError):
            PeerPolicy.from_dict(mutated(revoked_key_ids=bad_revoked))
    with pytest.raises(PolicyViolationError):
        PeerPolicy.from_dict(mutated(required_context=5))
    with pytest.raises(PolicyViolationError):
        PeerPolicy.from_dict(mutated(extra_field=1))
    d_missing = json.loads(json.dumps(base))
    del d_missing["epoch"]
    with pytest.raises(PolicyViolationError):  # typed, not raw KeyError
        PeerPolicy.from_dict(d_missing)
    with pytest.raises(PolicyViolationError):
        PeerPolicy.from_dict([1, 2, 3])  # type: ignore[arg-type]
    # control: canonical roundtrip still works
    assert PeerPolicy.from_dict(json.loads(json.dumps(base))).epoch == 2


def test_signed_bundle_strict_json(store: AdmissionStore, keys: SimpleNamespace) -> None:
    """F8: non-canonical signed bundle JSON is rejected at parse time (no coercion)."""
    bundle = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=NOW)
    base = bundle.to_dict()

    def mutated(**changes: object) -> dict[str, object]:
        d: dict[str, object] = json.loads(json.dumps(base))
        d.update(changes)
        return d

    # Real signed bundle with policy.epoch tampered to 2.9 / "2" / true
    for bad_epoch in (2.9, "2", True):
        d = json.loads(json.dumps(base))
        d["policy"]["epoch"] = bad_epoch
        with pytest.raises(PolicyViolationError):
            SignedPolicyBundle.from_dict(d)
    with pytest.raises(PolicyViolationError):
        SignedPolicyBundle.from_dict(mutated(suite_id=str(base["suite_id"])))
    with pytest.raises(PolicyViolationError):
        SignedPolicyBundle.from_dict(mutated(issued_at=True))
    with pytest.raises(PolicyViolationError):
        SignedPolicyBundle.from_dict(mutated(admin_key_id=123))
    with pytest.raises(PolicyViolationError):
        SignedPolicyBundle.from_dict(mutated(reason=5))
    with pytest.raises(PolicyViolationError):
        SignedPolicyBundle.from_dict(mutated(sig_pq_b64=5))
    with pytest.raises(PolicyViolationError):
        SignedPolicyBundle.from_dict(mutated(extra_field=1))
    d_missing = json.loads(json.dumps(base))
    del d_missing["sig_pq_b64"]
    with pytest.raises(SignedPolicyError):  # typed, not raw KeyError
        SignedPolicyBundle.from_dict(d_missing)
    # control: canonical bundle still parses and verifies
    rb = SignedPolicyBundle.from_dict(json.loads(json.dumps(base)))
    assert verify_policy_bundle(rb, keys.admin.public, route_id=ROUTE, current_epoch=1, now_utc=NOW).epoch == 2


def test_caller_controlled_time_params_documented_as_trust_boundary(
    store: AdmissionStore, keys: SimpleNamespace
) -> None:
    """now_utc/max_clock_skew are caller-controlled library parameters.

    The boundary is DOCUMENTED (not fixed in the library API): the docstrings must state
    it, and the behavior is characterized here with executed evidence.
    """
    apply_doc = (AdmissionStore.apply_signed_policy.__doc__ or "").lower()
    verify_doc = (verify_policy_bundle.__doc__ or "").lower()
    admit_doc = (AdmissionStore.admit_bytes.__doc__ or "").lower()
    assert "caller-controlled" in apply_doc and "trust boundary" in apply_doc
    assert "caller-controlled" in verify_doc and "trust boundary" in verify_doc
    assert "caller-controlled" in admit_doc and "trust boundary" in admit_doc
    # behavior characterization (documented boundary, not a vulnerability in the store path)
    provision(store, keys)
    stale = sign_policy_bundle(make_policy(ROUTE, 2), keys.admin, route_id=ROUTE, issued_at=0)
    with pytest.raises(SignedPolicyError) as ei:
        store.apply_signed_policy(ROUTE, stale, now_utc=NOW)
    assert ei.value.code == "STALE_ISSUED_AT"
    applied = store.apply_signed_policy(ROUTE, stale, now_utc=0, max_clock_skew=300)
    assert applied.epoch == 2  # caller-controlled now_utc defeats freshness (documented)"
