"""Signed policy bundle distribution and emergency suite kill-switch for pqenv.

Bundle format `pqenv-signed-policy-v2`:
- The signed message binds `route_id` (cross-route replay of a bundle is impossible)
  in addition to suite_id, issued_at, the policy digest
  (which covers policy_id, epoch, suites, tombstones, required_context) and reason.
- `policy_id` continuity: a bundle's `policy.policy_id` must equal its signed `route_id`;
  the store additionally requires continuity with the route's current policy_id.
- Strict epoch support: `verify_policy_bundle(..., current_epoch=N)` requires
  `bundle.epoch > N` (same-epoch equivocation is rejected). The legacy
  `min_epoch` parameter is retained with its original `<` semantics for compatibility.
- `issued_at` is bounded to u64 at construction (no raw `struct.error`) and
  checked against `now_utc ± max_clock_skew` when `now_utc` is supplied (the store path
  always supplies it, so stale bundles cannot be replayed through it).
- V1 bundles (`pqenv-signed-policy-v1`) are rejected with a typed `SignedPolicyError`
  (code `FORMAT_V1_REJECTED`); there is no silent migration.
- Emergency kill-switch defaults to `allow_archive_read=False` (a broken suite must not
  stay readable); archive capability remains an explicit opt-in.
- Admin key rotation is NOT supported in this release: the store-pinned admin key is
  immutable for the route's lifetime (reprovision-only). No threshold scheme is provided.

Parsing and validation hardening:
- **Strict canonical base64url:** `_b64d` mirrors the strict decoding of
  `keys._b64d`/`keystore._b64d`: alphabet-validated (`validate=True`) AND re-encode-checked,
  so a bundle signature field has exactly ONE canonical byte representation. Non-canonical
  encodings (inserted non-alphabet characters, whitespace, alternate pad bits) are rejected
  with typed `AuthenticationError` instead of verifying identically.
- **Strict canonical bundle JSON:** `SignedPolicyBundle.from_dict` and
  `__post_init__` perform NO `str()`/`int()` coercion; bool/float/str substitutes and
  unknown keys are rejected with typed `SignedPolicyError` (subclass of
  `PolicyViolationError`, so existing catch sites keep working).
- **Library trust boundary (documented, not fixed):** `now_utc` and
  `max_clock_skew` are CALLER-CONTROLLED parameters. A direct library caller can pass
  `now_utc=0` or a huge skew to defeat bundle freshness. Store/CLI paths default to real
  time, but the parameters remain caller-overridable by design. Production integrations
  MUST NOT expose these parameters to untrusted callers; freshness enforcement is only as
  strong as the caller's clock input.
- `admin_key_id` is validated with the strict ASCII 64-hex rule (`normalize_hex64`).
- The bundle `reason` rejects every Unicode Cc control character and lone surrogates.
- `SignedPolicyBundle.load` refuses files larger than `MAX_POLICY_JSON_BYTES`
  before parsing; duplicate/oversized policy lists are rejected by `PeerPolicy.from_dict`.
- Known limitation (documented): `verify_policy_bundle(current_epoch=None)` still
  defaults to no strict-epoch check for API compatibility. The store and the CLI always
  pass `current_epoch`; standalone callers must pass it to get rollback/equivocation
  protection.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature

from .envelope import sign_classical_message, verify_classical_message
from .errors import AuthenticationError, KeyValidationError, PolicyViolationError
from .keys import SigningKeyPair, SigningPublicKey
from .policy import (
    PeerPolicy,
    is_utf8_encodable,
    normalize_hex64,
    read_bounded_json_text,
    validate_route_id,
)
from .suites import SUITE_BY_ID, SuiteId, SuiteSpec, registry_suite

SIGNED_POLICY_FORMAT_VERSION = "pqenv-signed-policy-v2"
LEGACY_SIGNED_POLICY_FORMAT_VERSION = "pqenv-signed-policy-v1"
POLICY_BUNDLE_DOMAIN = b"pqenv-v2-policy:"
POLICY_SIG_PQ_CONTEXT_PREFIX = b"pqenv-v2-policy-sig:"
POLICY_SIG_CL_PREFIX = b"pqenv-v2-policy-cl:"
# Kept for backward compatibility of the public module attribute; the classical
# sign/verify now delegates to `envelope.sign_classical_message`/`verify_classical_message`.
P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

MAX_ISSUED_AT = 2**64 - 1
"""u64 upper bound for bundle `issued_at` (struct ">Q" range)."""

MAX_REASON_LEN = 256
"""Explicit bound for the signed bundle `reason` string."""


class SignedPolicyError(PolicyViolationError):
    """Typed policy-bundle rejection carrying a stable machine-readable `code`.

    Subclasses `PolicyViolationError` so existing `except PolicyViolationError` call sites
    keep working. `code` is a short uppercase token suitable for audit detail hashing.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _b64d(text: str, field: str) -> bytes:
    """Strict canonical base64url decode: alphabet-validated and re-encode-checked.

    Mirrors the strict decoding of `keys._b64d`/`keystore._b64d`. Non-canonical encodings
    of the same bytes (inserted non-alphabet characters, whitespace, alternate pad bits,
    missing/extra padding) are rejected, so one signature has exactly one canonical text
    representation — file-hash/allowlist canonicality assumptions hold.
    """
    if not isinstance(text, str):
        raise AuthenticationError(f"Policy signature field {field!r} must be a base64url string")
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise AuthenticationError(f"Invalid base64url in policy signature field {field!r}") from exc
    try:
        decoded = base64.b64decode(raw, altchars=b"-_", validate=True)
    except Exception as exc:
        raise AuthenticationError(f"Invalid base64url in policy signature field {field!r}") from exc
    if _b64e(decoded) != text:
        raise AuthenticationError(f"Non-canonical base64url in policy signature field {field!r}")
    return decoded


def _validate_reason(reason: str) -> str:
    """Enforce explicit length/control-character bounds on the bundle reason."""
    if not isinstance(reason, str):
        raise SignedPolicyError("BAD_REASON", "reason must be a string")
    if len(reason) > MAX_REASON_LEN:
        raise SignedPolicyError(
            "BAD_REASON", f"reason exceeds maximum length {MAX_REASON_LEN} (got {len(reason)})"
        )
    # All Unicode Cc control characters (C0, DEL and C1) are rejected, and the
    # reason must be UTF-8 encodable — a lone surrogate used to escape as a raw
    # UnicodeEncodeError while building the signing message.
    if any(unicodedata.category(ch) == "Cc" for ch in reason):
        raise SignedPolicyError("BAD_REASON", "reason must not contain control characters")
    if not is_utf8_encodable(reason):
        raise SignedPolicyError("BAD_REASON", "reason must be valid UTF-8 text (no lone surrogates)")
    return reason


def _validate_issued_at(issued_at: int) -> int:
    """Enforce the u64 bound on `issued_at` (prevents a raw struct.error when signing)."""
    if isinstance(issued_at, bool) or not isinstance(issued_at, int):
        raise SignedPolicyError("BAD_ISSUED_AT", f"issued_at must be an integer, got {issued_at!r}")
    if not (0 <= issued_at <= MAX_ISSUED_AT):
        raise SignedPolicyError(
            "BAD_ISSUED_AT", f"issued_at must be within u64 range 0..{MAX_ISSUED_AT}, got {issued_at}"
        )
    return issued_at


_BUNDLE_DICT_KEYS = frozenset(
    {
        "format",
        "policy",
        "admin_key_id",
        "suite_id",
        "issued_at",
        "reason",
        "route_id",
        "sig_pq_b64",
        "sig_cl_b64",
    }
)
"""Exact key set of the canonical signed-bundle JSON object."""


def _require_str_field(data: dict[str, Any], field: str) -> str:
    """Strict string field extraction: missing/wrong-typed -> typed error."""
    value = data.get(field)
    if not isinstance(value, str):
        raise SignedPolicyError(
            "BAD_BUNDLE", f"Signed policy bundle field {field!r} must be a string, got {value!r}"
        )
    return value


def _require_int_field(data: dict[str, Any], field: str) -> int:
    """Strict integer field extraction: bool/float/str rejected, no coercion."""
    value = data.get(field)
    if isinstance(value, bool) or not isinstance(value, int):
        raise SignedPolicyError(
            "BAD_BUNDLE", f"Signed policy bundle field {field!r} must be an integer, got {value!r}"
        )
    return value


def _policy_signing_message(
    policy: PeerPolicy,
    suite_id: int,
    issued_at: int,
    reason: str,
    route_id: str,
) -> bytes:
    """Build canonical domain-separated bytes signed for a policy bundle.

    v2 adds the length-prefixed `route_id` so a bundle cannot be replayed across
    routes. The policy digest covers policy_id/epoch/suites/tombstones/context.
    """
    policy_digest = hashlib.sha3_256(policy.canonical_policy_bytes()).digest()
    reason_bytes = reason.encode("utf-8")
    route_bytes = route_id.encode("utf-8")
    return b"".join(
        [
            POLICY_BUNDLE_DOMAIN,
            struct.pack(">H", len(route_bytes)),
            route_bytes,
            struct.pack(">HQ", suite_id, issued_at),
            policy_digest,
            struct.pack(">I", len(reason_bytes)),
            reason_bytes,
        ]
    )


def _sig_pq_context(suite: SuiteSpec) -> bytes:
    return POLICY_SIG_PQ_CONTEXT_PREFIX + struct.pack(">H", int(suite.suite_id))


def _sig_cl_message(suite: SuiteSpec, message: bytes) -> bytes:
    digest = hashlib.sha3_256(message).digest()
    return POLICY_SIG_CL_PREFIX + struct.pack(">H", int(suite.suite_id)) + digest


def _registry_admin_suite(key: object, *, signing: bool) -> SuiteSpec:
    """The registry suite an admin key carries, or a typed error.

    Key constructors pin registry suites; this re-check also catches a key object whose
    `suite` was swapped after construction (`object.__setattr__`) for a non-registry
    copy, e.g. one that claims `is_hybrid=False` so the classical check would be skipped.
    Signing raises `SignedPolicyError("BAD_ADMIN_KEY")`; verification raises
    `AuthenticationError` (mapped to a REJECTED `BUNDLE_AUTH_FAILED` event by the store).
    """
    suite = getattr(key, "suite", None)
    try:
        if not isinstance(suite, SuiteSpec):
            raise ValueError("admin key does not carry a SuiteSpec")
        return registry_suite(suite)
    except ValueError as exc:
        if signing:
            raise SignedPolicyError(
                "BAD_ADMIN_KEY", f"Admin signing key suite is not a registered suite: {exc}"
            ) from exc
        raise AuthenticationError(
            f"Admin public key suite is not a registered suite: {exc}"
        ) from exc


def _sign_classical(admin_key: SigningKeyPair, message: bytes) -> bytes:
    """Classical policy signature via the shared envelope signer (low-S ECDSA)."""
    suite = _registry_admin_suite(admin_key, signing=True)
    try:
        return sign_classical_message(admin_key, _sig_cl_message(suite, message))
    except KeyValidationError as exc:
        raise SignedPolicyError("BAD_ADMIN_KEY", f"Admin signing key rejected: {exc}") from exc


def _verify_classical(admin_pub: SigningPublicKey, sig_cl: bytes, message: bytes) -> None:
    """Classical policy verification via the shared envelope verifier.

    Dispatches on the REGISTRY suite (never skips the classical check for a hybrid
    suite); high-S ECDSA still verifies for backward compatibility (deliberate choice).
    """
    suite = _registry_admin_suite(admin_pub, signing=False)
    if len(sig_cl) != suite.sig_cl_len:
        raise AuthenticationError(
            f"Invalid classical policy signature length: got {len(sig_cl)}, expected {suite.sig_cl_len}"
        )
    try:
        verify_classical_message(admin_pub, sig_cl, _sig_cl_message(suite, message))
    except KeyValidationError as exc:
        raise AuthenticationError(f"Admin public key rejected: {exc}") from exc


@dataclass(frozen=True, slots=True)
class SignedPolicyBundle:
    """Signed administrative policy update bundle (format `pqenv-signed-policy-v2`).

    `route_id` is part of the signed message: the bundle is bound to exactly one route.
    `policy.policy_id` must equal `route_id` (initial provisioning rule + continuity).
    """

    policy: PeerPolicy
    admin_key_id: str
    suite_id: int
    issued_at: int
    reason: str
    route_id: str
    sig_pq_b64: str
    sig_cl_b64: str
    format: str = SIGNED_POLICY_FORMAT_VERSION

    def __post_init__(self) -> None:
        if self.format == LEGACY_SIGNED_POLICY_FORMAT_VERSION:
            raise SignedPolicyError(
                "FORMAT_V1_REJECTED",
                "pqenv-signed-policy-v1 bundles are rejected (no silent migration); "
                "re-sign with pqenv-signed-policy-v2",
            )
        if self.format != SIGNED_POLICY_FORMAT_VERSION:
            raise SignedPolicyError(
                "UNSUPPORTED_FORMAT", f"Unsupported signed policy format: {self.format!r}"
            )
        # Strict runtime type checks for direct construction (no coercion, and
        # no raw AttributeError/ValueError from format strings or .strip() on non-str).
        if not isinstance(self.policy, PeerPolicy):
            raise SignedPolicyError(
                "BAD_BUNDLE", f"policy must be a PeerPolicy, got {type(self.policy).__name__}"
            )
        if isinstance(self.suite_id, bool) or not isinstance(self.suite_id, int):
            raise SignedPolicyError(
                "BAD_SUITE_ID", f"suite_id must be an integer, got {self.suite_id!r}"
            )
        if self.suite_id not in SUITE_BY_ID:
            raise SignedPolicyError(
                "UNKNOWN_SUITE", f"Unknown suite_id in signed policy: 0x{self.suite_id:04x}"
            )
        if not isinstance(self.admin_key_id, str):
            raise SignedPolicyError(
                "BAD_ADMIN_KEY_ID",
                f"admin_key_id must be a string, got {type(self.admin_key_id).__name__}",
            )
        # Strict ASCII 64-hex after strip/lower (bytes.fromhex tolerated internal
        # whitespace, so a non-canonical admin_key_id could be carried in a bundle).
        norm_kid = normalize_hex64(self.admin_key_id)
        if norm_kid is None:
            raise SignedPolicyError(
                "BAD_ADMIN_KEY_ID", "admin_key_id must be a 64-char hex SHA3-256 digest"
            )
        if norm_kid != self.admin_key_id:
            object.__setattr__(self, "admin_key_id", norm_kid)
        _validate_issued_at(self.issued_at)
        _validate_reason(self.reason)
        if not isinstance(self.sig_pq_b64, str) or not isinstance(self.sig_cl_b64, str):
            raise SignedPolicyError(
                "BAD_BUNDLE", "sig_pq_b64 and sig_cl_b64 must be base64url strings"
            )
        try:
            norm_route = validate_route_id(self.route_id)
        except PolicyViolationError as exc:
            raise SignedPolicyError("BAD_ROUTE_ID", str(exc)) from exc
        if norm_route != self.route_id:
            object.__setattr__(self, "route_id", norm_route)
        if self.policy.policy_id != self.route_id:
            raise SignedPolicyError(
                "POLICY_ID_MISMATCH",
                f"policy_id {self.policy.policy_id!r} must equal signed route_id {self.route_id!r} "
                "(initial provisioning rule + continuity)",
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "policy": self.policy.to_dict(),
            "admin_key_id": self.admin_key_id,
            "suite_id": self.suite_id,
            "issued_at": self.issued_at,
            "reason": self.reason,
            "route_id": self.route_id,
            "sig_pq_b64": self.sig_pq_b64,
            "sig_cl_b64": self.sig_cl_b64,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignedPolicyBundle:
        """Strict canonical parse: NO str()/int() coercion, typed errors.

        bool/float/str substitutes for integer fields, non-string fields, non-canonical
        policy objects (strict `PeerPolicy.from_dict`) and unknown keys are rejected with
        typed `SignedPolicyError`. Missing fields raise `SignedPolicyError`, never a raw
        `KeyError`/`TypeError`/`ValueError`.
        """
        if not isinstance(data, dict):
            raise SignedPolicyError(
                "BAD_BUNDLE", f"Signed policy bundle must be a JSON object, got {type(data).__name__}"
            )
        unknown = set(data) - _BUNDLE_DICT_KEYS
        if unknown:
            raise SignedPolicyError("BAD_BUNDLE", f"Unknown signed bundle fields: {sorted(unknown)}")
        fmt = data.get("format")
        if fmt == LEGACY_SIGNED_POLICY_FORMAT_VERSION:
            raise SignedPolicyError(
                "FORMAT_V1_REJECTED",
                "pqenv-signed-policy-v1 bundles are rejected (no silent migration); "
                "re-sign with pqenv-signed-policy-v2",
            )
        if fmt != SIGNED_POLICY_FORMAT_VERSION:
            raise SignedPolicyError("UNSUPPORTED_FORMAT", f"Unsupported signed policy format: {fmt!r}")
        policy_raw = data.get("policy")
        if not isinstance(policy_raw, dict):
            raise SignedPolicyError("BAD_BUNDLE", "Signed policy bundle missing 'policy' object")
        try:
            policy = PeerPolicy.from_dict(policy_raw)
        except PolicyViolationError as exc:
            raise SignedPolicyError(
                "BAD_POLICY", f"Invalid policy object in signed policy bundle: {exc}"
            ) from exc
        reason = data.get("reason", "")
        if not isinstance(reason, str):
            raise SignedPolicyError("BAD_REASON", f"reason must be a string, got {reason!r}")
        route_raw = data.get("route_id")
        if not isinstance(route_raw, str):
            raise SignedPolicyError("BAD_ROUTE_ID", "Signed policy bundle missing string 'route_id'")
        sig_cl_raw = data.get("sig_cl_b64", "")
        if not isinstance(sig_cl_raw, str):
            raise SignedPolicyError("BAD_BUNDLE", f"sig_cl_b64 must be a string, got {sig_cl_raw!r}")
        return cls(
            format=SIGNED_POLICY_FORMAT_VERSION,
            policy=policy,
            admin_key_id=_require_str_field(data, "admin_key_id"),
            suite_id=_require_int_field(data, "suite_id"),
            issued_at=_require_int_field(data, "issued_at"),
            reason=reason,
            route_id=route_raw,
            sig_pq_b64=_require_str_field(data, "sig_pq_b64"),
            sig_cl_b64=sig_cl_raw,
        )

    @classmethod
    def load(cls, path: str | Path) -> SignedPolicyBundle:
        """Load a bundle JSON file; size-bounded before parsing."""
        try:
            text = read_bounded_json_text(path, "signed policy bundle")
        except SignedPolicyError:
            raise
        except PolicyViolationError as exc:
            raise SignedPolicyError("BAD_BUNDLE", str(exc)) from exc
        return cls.from_dict(json.loads(text))


def sign_policy_bundle(
    policy: PeerPolicy,
    admin_key: SigningKeyPair,
    *,
    route_id: str,
    reason: str = "",
    issued_at: int | None = None,
) -> SignedPolicyBundle:
    """Sign a `PeerPolicy` snapshot for exactly one `route_id` using an admin `SigningKeyPair`.

    `route_id` is required. `policy.policy_id` must equal `route_id`; `issued_at`
    defaults to now and must fit u64. Reason is bounded to 256 chars without controls.
    """
    try:
        norm_route = validate_route_id(route_id)
    except PolicyViolationError as exc:
        raise SignedPolicyError("BAD_ROUTE_ID", str(exc)) from exc
    if policy.policy_id != norm_route:
        raise SignedPolicyError(
            "POLICY_ID_MISMATCH",
            f"policy_id {policy.policy_id!r} must equal route_id {norm_route!r}",
        )
    ts = int(time.time()) if issued_at is None else issued_at
    _validate_issued_at(ts)
    _validate_reason(reason)
    suite = _registry_admin_suite(admin_key, signing=True)
    suite_id = int(suite.suite_id)
    message = _policy_signing_message(policy, suite_id, ts, reason, norm_route)
    sig_pq = admin_key.pq_object().sign(message, context=_sig_pq_context(suite))
    sig_cl = _sign_classical(admin_key, message)
    return SignedPolicyBundle(
        format=SIGNED_POLICY_FORMAT_VERSION,
        policy=policy,
        admin_key_id=admin_key.key_id_hex,
        suite_id=suite_id,
        issued_at=ts,
        reason=reason,
        route_id=norm_route,
        sig_pq_b64=_b64e(sig_pq),
        sig_cl_b64=_b64e(sig_cl) if sig_cl else "",
    )


def verify_policy_bundle(
    bundle: SignedPolicyBundle,
    admin_pub: SigningPublicKey,
    *,
    route_id: str,
    current_epoch: int | None = None,
    min_epoch: int = 1,
    now_utc: int | None = None,
    max_clock_skew: int = 300,
) -> PeerPolicy:
    """Verify admin signatures, key identity, route binding and epoch before accepting a policy.

    - `route_id` is required: the bundle's signed route_id must match it exactly,
      preventing cross-route replay.
    - `current_epoch=N` enforces strict monotonicity `bundle.epoch > N` (same-epoch
      equivocation is rejected). Legacy `min_epoch` keeps its original
      `bundle.epoch < min_epoch` rejection for compatibility.
    - If `now_utc` is supplied, `issued_at` must lie within `now_utc ± max_clock_skew`
      (freshness). The store path always supplies it; standalone verification
      without `now_utc` performs bounds checking only.

    Library trust boundary (documented, not fixed): `now_utc`/`max_clock_skew`
    are CALLER-CONTROLLED. A direct library caller can defeat freshness by passing
    `now_utc=0` or an oversized skew. Production integrations MUST NOT expose these
    parameters to untrusted callers.
    """
    if bundle.format != SIGNED_POLICY_FORMAT_VERSION:
        raise SignedPolicyError(
            "UNSUPPORTED_FORMAT", f"Unsupported signed policy format: {bundle.format!r}"
        )
    try:
        norm_route = validate_route_id(route_id)
    except PolicyViolationError as exc:
        raise SignedPolicyError("BAD_ROUTE_ID", str(exc)) from exc
    if bundle.route_id != norm_route:
        raise SignedPolicyError(
            "ROUTE_MISMATCH",
            f"Policy bundle is signed for route {bundle.route_id!r}, not {norm_route!r}",
        )
    if bundle.policy.policy_id != bundle.route_id:
        raise SignedPolicyError(
            "POLICY_ID_MISMATCH",
            f"policy_id {bundle.policy.policy_id!r} does not match signed route_id {bundle.route_id!r}",
        )
    suite = _registry_admin_suite(admin_pub, signing=False)
    expected_suite_id = int(suite.suite_id)
    if bundle.suite_id != expected_suite_id:
        raise AuthenticationError(
            f"Policy bundle suite 0x{bundle.suite_id:04x} does not match admin key suite 0x{expected_suite_id:04x}"
        )
    if bundle.admin_key_id != admin_pub.key_id_hex:
        raise AuthenticationError("Policy bundle admin_key_id does not match admin public key")

    sig_pq = _b64d(bundle.sig_pq_b64, "sig_pq_b64")
    if len(sig_pq) != suite.sig_pq_len:
        raise AuthenticationError(
            f"Invalid {suite.pq_sig} policy signature length: got {len(sig_pq)}, expected {suite.sig_pq_len}"
        )
    sig_cl = _b64d(bundle.sig_cl_b64, "sig_cl_b64") if bundle.sig_cl_b64 else b""

    message = _policy_signing_message(
        bundle.policy, bundle.suite_id, bundle.issued_at, bundle.reason, bundle.route_id
    )
    try:
        admin_pub.pq_object().verify(sig_pq, message, context=_sig_pq_context(suite))
    except InvalidSignature as exc:
        raise AuthenticationError(f"{suite.pq_sig} policy signature verification failed") from exc

    _verify_classical(admin_pub, sig_cl, message)

    if bundle.policy.epoch < min_epoch:
        raise SignedPolicyError(
            "EPOCH_ROLLBACK",
            f"Policy epoch rollback rejected: bundle epoch {bundle.policy.epoch} < min_epoch {min_epoch}",
        )
    if current_epoch is not None and bundle.policy.epoch <= current_epoch:
        raise SignedPolicyError(
            "EPOCH_ROLLBACK",
            f"Policy epoch rollback rejected: bundle epoch {bundle.policy.epoch} "
            f"<= current epoch {current_epoch} (strict monotonicity required)",
        )
    if now_utc is not None:
        if max_clock_skew < 0:
            raise SignedPolicyError("BAD_SKEW", f"max_clock_skew must be >= 0, got {max_clock_skew}")
        if bundle.issued_at > now_utc + max_clock_skew:
            raise SignedPolicyError(
                "FUTURE_ISSUED_AT",
                f"Bundle issued_at {bundle.issued_at} is more than {max_clock_skew}s in the future "
                f"(now {now_utc})",
            )
        if bundle.issued_at < now_utc - max_clock_skew:
            raise SignedPolicyError(
                "STALE_ISSUED_AT",
                f"Bundle issued_at {bundle.issued_at} is stale (older than {max_clock_skew}s "
                f"before now {now_utc})",
            )
    return bundle.policy


def emergency_kill_switch(
    current_policy: PeerPolicy,
    retire_suite: int | str | SuiteId,
    admin_key: SigningKeyPair,
    *,
    route_id: str,
    reason: str,
    allow_archive_read: bool = False,
    issued_at: int | None = None,
) -> SignedPolicyBundle:
    """Produce a signed epoch+1 emergency kill-switch bundle retiring a broken suite.

    `allow_archive_read` defaults to **False**: a suite killed because
    it is broken must not remain readable in archive mode unless an operator explicitly
    opts in. `route_id` is required and must equal `current_policy.policy_id`.

    Note (known limitation): the next epoch is derived from the caller-supplied
    `current_policy` snapshot. Callers must fetch the live policy via
    `AdmissionStore.get_route()` immediately before building the kill switch; a bundle
    derived from a stale snapshot is rejected by the store's strict epoch CAS.
    """
    next_policy = current_policy.retire_suite(retire_suite, allow_archive_read=allow_archive_read)
    return sign_policy_bundle(
        next_policy, admin_key, route_id=route_id, reason=reason, issued_at=issued_at
    )


def save_policy_bundle(bundle: SignedPolicyBundle, path: str | Path) -> None:
    """Persist a `SignedPolicyBundle` as canonical JSON."""
    bundle.save(path)


def load_policy_bundle(path: str | Path) -> SignedPolicyBundle:
    """Load and structurally validate a `SignedPolicyBundle` from JSON."""
    return SignedPolicyBundle.load(path)


__all__ = [
    "LEGACY_SIGNED_POLICY_FORMAT_VERSION",
    "MAX_ISSUED_AT",
    "MAX_REASON_LEN",
    "SIGNED_POLICY_FORMAT_VERSION",
    "SignedPolicyBundle",
    "SignedPolicyError",
    "emergency_kill_switch",
    "load_policy_bundle",
    "save_policy_bundle",
    "sign_policy_bundle",
    "verify_policy_bundle",
]
