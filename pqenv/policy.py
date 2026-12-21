"""Monotonic per-peer / per-route suite policy and retirement state machine.

Design goals:
- Monotonic `epoch` counter prevents silent policy rollback.
- Retiring a suite permanently removes it from `allowed_suites` for live admission
  (blocking suite resurrection / downgrade).
- Explicitly separates **live admission** from **`archive_read`** mode (solving the
  tension between no-resurrection and historical archive readability).
- Permanent `revoked_key_ids` tombstones reject revoked sender or recipient keys before decryption.

Hardening semantics:
- **Tombstones:** only `retired_suites` and `revoked_key_ids` are irreversible. A suite that
  was merely *dropped* from `allowed_suites` without `retire_suite()` may be re-added by a
  later policy epoch — this is intentional crypto agility, not a resurrection bug. Administrators
  who need sticky removal MUST use `retire_suite()`. `apply_signed_policy` enforces the
  tombstone subset invariants; it deliberately does NOT make plain `allowed_suites` removals
  sticky.
- **`required_context` is enforced in BOTH live and `archive_read` mode.** The previous
  archive-mode context bypass is removed. The only remaining
  archive-mode carve-out is expiry bypass, which lives in the stream layer and requires an
  explicit operator capability.
- **Canonical route-id rule:** 1–128 characters after stripping, no control characters,
  no silent truncation — enforced everywhere via `validate_route_id`.

- **Strict canonical `from_dict`:** `PeerPolicy.from_dict` performs NO type
  coercion. bool/float/str substitutes for integer fields, non-string ids, non-canonical
  (non-64-lowercase-hex) `revoked_key_ids` entries and unknown keys are rejected with typed
  `PolicyViolationError` — never coerced (coercion let non-canonical signed bundle JSON
  verify identically, breaking file-hash/canonicality assumptions) and never as a raw
  `KeyError`/`ValueError`.
- **Strict 64-hex:** key ids are validated with an ASCII `[0-9a-f]{64}` full match
  (`normalize_hex64` / `is_canonical_hex64`). `bytes.fromhex` alone accepted internal
  whitespace, so a 64-char string such as `"aa" + " " * 60 + "bb"` was stored as a
  revocation tombstone that could never match a real key id (fail-open revocation).
  `revoke_key` now raises `InvalidKeyIdError` (a `PolicyViolationError` that is also a
  `ValueError`, so pre-existing `except ValueError` callers keep working).
- **Identifier hygiene:** route ids reject Unicode categories Cc (incl. C1), Cf (bidi
  overrides, zero-width, BOM), Cs (lone surrogates: previously a raw `UnicodeEncodeError` at
  the SQLite binding) and Zl/Zp. No NFC normalization is applied (deliberate choice).
- **Strict constructor:** `PeerPolicy.__post_init__` enforces types (no bool
  epochs/suites, no lists for suite sets, canonical `policy_id`, canonical revoked ids,
  encodable `required_context`) and the epoch range `1..MAX_POLICY_EPOCH` (SQLite INTEGER
  max), so an out-of-range epoch is a typed error instead of a raw `OverflowError` later.
- **Resource bounds:** `from_dict` rejects duplicate list entries and lists longer
  than `MAX_SUITE_LIST_LEN` / `MAX_REVOKED_KEY_IDS`; `load` refuses files larger than
  `MAX_POLICY_JSON_BYTES` before parsing.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import PolicyViolationError
from .suites import SUITE_BY_ID, SuiteId, get_suite

POLICY_FORMAT_VERSION = "pqenv-policy-v1"

MAX_ROUTE_ID_LEN = 128
"""Canonical maximum route-id length. Overlong ids are rejected, never truncated."""

MAX_POLICY_EPOCH = 2**63 - 1
"""Largest representable policy epoch (SQLite signed 64-bit INTEGER max)."""

MAX_REVOKED_KEY_IDS = 4096
"""Upper bound on `revoked_key_ids` entries in one policy."""

MAX_SUITE_LIST_LEN = 64
"""Upper bound on each suite array in a serialized policy."""

MAX_POLICY_JSON_BYTES = 1024 * 1024
"""Maximum size of a policy or signed-bundle JSON file read from disk."""

_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_UNSAFE_IDENTIFIER_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


class InvalidKeyIdError(PolicyViolationError, ValueError):
    """Non-canonical key id. Also a `ValueError` for backward compatibility."""


def is_canonical_hex64(value: object) -> bool:
    """True iff `value` is exactly 64 lowercase ASCII hex characters (no normalization)."""
    return isinstance(value, str) and _HEX64_RE.fullmatch(value) is not None


class UnknownSuiteError(PolicyViolationError, ValueError):
    """Suite identifier rejected by the registry (`suites.get_suite`).

    Subclasses `ValueError` so callers that caught the raw `ValueError` from
    `get_suite` (bools, non-ASCII digits, non-registry specs) keep working.
    """


def _resolve_suite_id(suite: object) -> int:
    """Map `get_suite` failures to the typed `UnknownSuiteError`."""
    try:
        return int(get_suite(suite).suite_id)  # type: ignore[arg-type]
    except (ValueError, TypeError) as exc:
        raise UnknownSuiteError(f"Unknown or non-registry suite: {suite!r}") from exc


def normalize_hex64(value: object) -> str | None:
    """Strip surrounding whitespace and lower-case, then require strict 64-hex.

    Returns the canonical form, or `None` if the value is not a string or is not exactly
    64 ASCII hex digits after normalization. Internal whitespace, non-ASCII digits and
    other characters that `bytes.fromhex` tolerates are rejected.
    """
    if not isinstance(value, str):
        return None
    norm = value.strip().lower()
    return norm if _HEX64_RE.fullmatch(norm) is not None else None


def has_unsafe_identifier_chars(value: str) -> bool:
    """True if `value` contains control, format (bidi/zero-width), surrogate or line/paragraph
    separator code points (Unicode categories Cc, Cf, Cs, Zl, Zp)."""
    return any(unicodedata.category(ch) in _UNSAFE_IDENTIFIER_CATEGORIES for ch in value)


def is_utf8_encodable(value: str) -> bool:
    """True if `value` can be encoded as UTF-8 (i.e. contains no lone surrogates)."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True

_POLICY_DICT_KEYS = frozenset(
    {
        "format",
        "policy_id",
        "epoch",
        "allowed_suites",
        "retired_suites",
        "archived_read_suites",
        "revoked_key_ids",
        "required_context",
    }
)
"""Exact key set of the canonical policy JSON object (unknown keys are rejected)."""


def _strict_int_list(value: Any, field: str, *, required: bool) -> list[int]:
    """Strict integer-array parse for policy suite fields (no coercion).

    bool/float/str elements are rejected with typed `PolicyViolationError`.
    """
    if value is None:
        if required:
            raise PolicyViolationError(f"Missing required policy field {field!r}")
        return []
    if not isinstance(value, (list, tuple)):
        raise PolicyViolationError(f"Policy field {field!r} must be an array of integers")
    if len(value) > MAX_SUITE_LIST_LEN:
        raise PolicyViolationError(
            f"Policy field {field!r} exceeds {MAX_SUITE_LIST_LEN} entries"
        )
    out: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int):
            raise PolicyViolationError(
                f"Policy field {field!r} entries must be integers, got {item!r}"
            )
        out.append(item)
    if len(set(out)) != len(out):
        raise PolicyViolationError(
            f"Policy field {field!r} contains duplicate entries (non-canonical)"
        )
    return out


def validate_route_id(route_id: str) -> str:
    """Return the canonical form of `route_id` or raise `PolicyViolationError`.

    Canonical rule: strip surrounding whitespace, require 1–128 characters,
    reject control characters. Overlong or invalid ids are rejected — never silently
    truncated — so audit attribution, inbox keys and route lookups all use one identical
    normalization.

    "Control characters" means every code point in Unicode categories Cc
    (C0, DEL and C1), Cf (bidi overrides/isolates, zero-width characters, BOM), Cs (lone
    surrogates, which are not UTF-8 encodable) and Zl/Zp (line/paragraph separators). No
    NFC normalization or case folding is applied (deliberate choice).
    """
    if not isinstance(route_id, str):
        raise PolicyViolationError(f"route_id must be a string, got {type(route_id).__name__}")
    norm = route_id.strip()
    if not norm:
        raise PolicyViolationError("route_id must not be empty")
    if len(norm) > MAX_ROUTE_ID_LEN:
        raise PolicyViolationError(
            f"route_id exceeds maximum length {MAX_ROUTE_ID_LEN} (got {len(norm)}); "
            "overlong route ids are rejected, not truncated"
        )
    if has_unsafe_identifier_chars(norm):
        raise PolicyViolationError(
            "route_id must not contain control, format (bidi/zero-width), surrogate or "
            "line/paragraph-separator characters"
        )
    return norm


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Audit-friendly result of a policy evaluation."""

    allowed: bool
    mode: str  # "live" | "archive_read"
    epoch: int
    suite_id: int
    warning: str | None = None


@dataclass(frozen=True, slots=True)
class PeerPolicy:
    """Immutable monotonic cryptographic policy snapshot.

    Re-addition semantics: `retired_suites` and `revoked_key_ids` are permanent
    tombstones — once present they can never be removed by a later epoch. `allowed_suites`
    removals are NOT sticky: re-adding a suite that was dropped without being retired is
    allowed so that crypto agility (re-enabling a suite after a false-positive retirement
    scare, or rotating algorithm preferences) does not require reprovisioning. Use
    `retire_suite()` when removal must be irreversible.
    """

    policy_id: str
    epoch: int
    allowed_suites: frozenset[int]
    retired_suites: frozenset[int]
    archived_read_suites: frozenset[int]
    revoked_key_ids: frozenset[str]
    required_context: str | None = None

    def __post_init__(self) -> None:
        # Strict runtime types (a bool epoch used to pass here and later made the
        # stored route permanently unloadable; a list for a suite set bypassed set algebra).
        if not isinstance(self.policy_id, str):
            raise PolicyViolationError(
                f"policy_id must be a string, got {type(self.policy_id).__name__}"
            )
        if validate_route_id(self.policy_id) != self.policy_id:
            raise PolicyViolationError(
                "policy_id must be canonical (no surrounding whitespace; same rule as route ids)"
            )
        if isinstance(self.epoch, bool) or not isinstance(self.epoch, int):
            raise PolicyViolationError(f"Policy epoch must be an integer, got {self.epoch!r}")
        # Bounded epoch — typed error instead of a raw OverflowError at the SQLite bind.
        if not (1 <= self.epoch <= MAX_POLICY_EPOCH):
            raise PolicyViolationError(
                f"Policy epoch must be within 1..{MAX_POLICY_EPOCH}, got {self.epoch}"
            )
        for field_name in ("allowed_suites", "retired_suites", "archived_read_suites"):
            raw = getattr(self, field_name)
            if not isinstance(raw, (frozenset, set)):
                raise PolicyViolationError(
                    f"{field_name} must be a frozenset of suite ids, got {type(raw).__name__}"
                )
            if any(isinstance(s, bool) or not isinstance(s, int) for s in raw):
                raise PolicyViolationError(f"{field_name} entries must be integers")
            if isinstance(raw, set):
                object.__setattr__(self, field_name, frozenset(raw))
        if not isinstance(self.revoked_key_ids, (frozenset, set)):
            raise PolicyViolationError(
                f"revoked_key_ids must be a frozenset of key ids, got {type(self.revoked_key_ids).__name__}"
            )
        if len(self.revoked_key_ids) > MAX_REVOKED_KEY_IDS:
            raise PolicyViolationError(
                f"revoked_key_ids exceeds {MAX_REVOKED_KEY_IDS} entries"
            )
        bad_ids = [k for k in self.revoked_key_ids if not is_canonical_hex64(k)]
        if bad_ids:
            # A non-canonical tombstone can never match a real key id (fail-open).
            raise InvalidKeyIdError(
                f"revoked_key_ids entries must be 64-char lowercase hex, got {bad_ids[0]!r}"
            )
        if isinstance(self.revoked_key_ids, set):
            object.__setattr__(self, "revoked_key_ids", frozenset(self.revoked_key_ids))
        if self.required_context is not None:
            if not isinstance(self.required_context, str):
                raise PolicyViolationError(
                    f"required_context must be a string or None, got {type(self.required_context).__name__}"
                )
            if not is_utf8_encodable(self.required_context):
                raise PolicyViolationError("required_context must be valid UTF-8 text (no lone surrogates)")
        unknown = (self.allowed_suites | self.retired_suites | self.archived_read_suites) - set(
            SUITE_BY_ID
        )
        if unknown:
            raise PolicyViolationError(f"Unknown suite IDs in policy: {sorted(unknown)}")
        overlap = self.allowed_suites & self.retired_suites
        if overlap:
            raise PolicyViolationError(
                f"Suites cannot be simultaneously allowed and retired: {sorted(overlap)}"
            )
        bad_archive = self.archived_read_suites - self.retired_suites
        if bad_archive:
            raise PolicyViolationError(
                f"archived_read_suites must be a subset of retired_suites: {sorted(bad_archive)}"
            )

    @classmethod
    def default(
        cls,
        policy_id: str = "default",
        *,
        allowed_suites: tuple[int | str | SuiteId, ...] = (
            SuiteId.HYBRID_MLKEM768_X25519_MLDSA65_ED25519,
            SuiteId.HYBRID_MLKEM1024_P384_MLDSA87_ECDSA384,
            SuiteId.PQONLY_MLKEM1024_MLDSA87,
            SuiteId.HYBRID_MLKEM1024_X448_MLDSA87_ED448_CHACHA20,
        ),
        required_context: str | None = None,
    ) -> PeerPolicy:
        resolved = frozenset(_resolve_suite_id(s) for s in allowed_suites)
        return cls(
            policy_id=policy_id,
            epoch=1,
            allowed_suites=resolved,
            retired_suites=frozenset(),
            archived_read_suites=frozenset(),
            revoked_key_ids=frozenset(),
            required_context=required_context,
        )

    def retire_suite(
        self,
        suite: int | str | SuiteId,
        *,
        allow_archive_read: bool = False,
    ) -> PeerPolicy:
        """Permanently retire a suite for live admission and increment epoch.

        Retirement is an irreversible tombstone. `allow_archive_read` (default False) is an
        explicit operator opt-in that additionally permits historical archive reads of the
        retired suite; it must never be enabled for a suite retired because it is broken.
        """
        sid = _resolve_suite_id(suite)
        new_allowed = self.allowed_suites - {sid}
        new_retired = self.retired_suites | {sid}
        new_archive = (
            self.archived_read_suites | {sid}
            if allow_archive_read
            else self.archived_read_suites - {sid}
        )
        return PeerPolicy(
            policy_id=self.policy_id,
            epoch=self.epoch + 1,
            allowed_suites=new_allowed,
            retired_suites=new_retired,
            archived_read_suites=new_archive,
            revoked_key_ids=self.revoked_key_ids,
            required_context=self.required_context,
        )

    def revoke_key(self, key_id_hex: str) -> PeerPolicy:
        """Add a permanent revocation tombstone for a sender or recipient key ID.

        Surrounding whitespace and upper case are normalized; anything else that is not
        exactly 64 ASCII hex digits raises `InvalidKeyIdError` (typed, and still a
        `ValueError`).
        """
        norm = normalize_hex64(key_id_hex)
        if norm is None:
            raise InvalidKeyIdError("Revoked key_id must be a 64-char hex SHA3-256 digest")
        return PeerPolicy(
            policy_id=self.policy_id,
            epoch=self.epoch + 1,
            allowed_suites=self.allowed_suites,
            retired_suites=self.retired_suites,
            archived_read_suites=self.archived_read_suites,
            revoked_key_ids=self.revoked_key_ids | {norm},
            required_context=self.required_context,
        )

    def check_seal(self, suite_id: int, sender_id_hex: str, recipient_id_hex: str, context: bytes) -> PolicyDecision:
        """Verify that sealing a new envelope is permitted under live policy."""
        self._check_common(sender_id_hex, recipient_id_hex, context, archive_read=False)
        if suite_id in self.retired_suites:
            raise PolicyViolationError(
                f"Suite 0x{suite_id:04x} is retired under policy {self.policy_id!r} (epoch {self.epoch})"
            )
        if suite_id not in self.allowed_suites:
            raise PolicyViolationError(
                f"Suite 0x{suite_id:04x} is not allowed under policy {self.policy_id!r} (epoch {self.epoch})"
            )
        return PolicyDecision(allowed=True, mode="live", epoch=self.epoch, suite_id=suite_id)

    def check_open(
        self,
        suite_id: int,
        sender_id_hex: str,
        recipient_id_hex: str,
        context: bytes,
        *,
        archive_read: bool = False,
    ) -> PolicyDecision:
        """Verify that opening an envelope is permitted under live or explicit archive_read mode.

        `required_context` and key revocation are enforced identically in both modes.
        `archive_read=True` only additionally permits opening suites listed in
        `archived_read_suites` (an explicit opt-in per retired suite); it never relaxes
        context or revocation checks.
        """
        self._check_common(sender_id_hex, recipient_id_hex, context, archive_read=archive_read)
        if suite_id in self.allowed_suites:
            return PolicyDecision(
                allowed=True,
                mode="archive_read" if archive_read else "live",
                epoch=self.epoch,
                suite_id=suite_id,
            )
        if suite_id in self.retired_suites:
            if archive_read and suite_id in self.archived_read_suites:
                return PolicyDecision(
                    allowed=True,
                    mode="archive_read",
                    epoch=self.epoch,
                    suite_id=suite_id,
                    warning=f"Opened historical archive under retired suite 0x{suite_id:04x}",
                )
            raise PolicyViolationError(
                f"Suite 0x{suite_id:04x} is retired (policy {self.policy_id!r} epoch {self.epoch}); "
                "refused in live mode (no-resurrection)"
            )
        raise PolicyViolationError(
            f"Suite 0x{suite_id:04x} is not permitted by policy {self.policy_id!r} (epoch {self.epoch})"
        )

    def _check_common(
        self,
        sender_id_hex: str,
        recipient_id_hex: str,
        context: bytes,
        *,
        archive_read: bool,
    ) -> None:
        """Shared revocation + context checks.

        `archive_read` is accepted for call-site compatibility but no longer relaxes any
        check: `required_context` is enforced in archive mode too, so archive reads cannot
        bypass the context binding.
        """
        del archive_read  # context and revocation are enforced identically in both modes
        s_norm = sender_id_hex.lower()
        r_norm = recipient_id_hex.lower()
        if s_norm in self.revoked_key_ids:
            raise PolicyViolationError(f"Sender key {s_norm[:16]}... is revoked")
        if r_norm in self.revoked_key_ids:
            raise PolicyViolationError(f"Recipient key {r_norm[:16]}... is revoked")
        if self.required_context is not None:
            expected = self.required_context.encode("utf-8")
            if context != expected:
                raise PolicyViolationError(
                    f"Envelope context {context!r} does not match required policy context {expected!r}"
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": POLICY_FORMAT_VERSION,
            "policy_id": self.policy_id,
            "epoch": self.epoch,
            "allowed_suites": sorted(self.allowed_suites),
            "retired_suites": sorted(self.retired_suites),
            "archived_read_suites": sorted(self.archived_read_suites),
            "revoked_key_ids": sorted(self.revoked_key_ids),
            "required_context": self.required_context,
        }

    def canonical_policy_bytes(self) -> bytes:
        """Return deterministic compact sorted UTF-8 JSON bytes for policy hashing/signing."""
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    def policy_hash_hex(self) -> str:
        """Return SHA3-256 hex digest over `canonical_policy_bytes()`."""
        return hashlib.sha3_256(self.canonical_policy_bytes()).hexdigest()

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PeerPolicy:
        """Strict canonical parse: NO type coercion, typed errors only.

        bool/float/str substitutes for integer fields, non-string ids, non-canonical
        `revoked_key_ids` entries (must be 64-char lowercase hex, matching `revoke_key`)
        and unknown keys are rejected with `PolicyViolationError`. Missing required
        fields raise `PolicyViolationError`, never a raw `KeyError`.
        """
        if not isinstance(data, dict):
            raise PolicyViolationError(f"Policy must be a JSON object, got {type(data).__name__}")
        unknown = set(data) - _POLICY_DICT_KEYS
        if unknown:
            raise PolicyViolationError(f"Unknown policy fields: {sorted(unknown)}")
        if data.get("format") != POLICY_FORMAT_VERSION:
            raise PolicyViolationError(f"Unsupported policy format: {data.get('format')!r}")
        policy_id = data.get("policy_id")
        if not isinstance(policy_id, str) or not policy_id.strip():
            raise PolicyViolationError(f"policy_id must be a non-empty string, got {policy_id!r}")
        epoch = data.get("epoch")
        if isinstance(epoch, bool) or not isinstance(epoch, int):
            raise PolicyViolationError(f"epoch must be an integer, got {epoch!r}")
        allowed = _strict_int_list(data.get("allowed_suites"), "allowed_suites", required=True)
        retired = _strict_int_list(data.get("retired_suites"), "retired_suites", required=True)
        archived = _strict_int_list(
            data.get("archived_read_suites", []), "archived_read_suites", required=False
        )
        revoked_raw = data.get("revoked_key_ids", [])
        if not isinstance(revoked_raw, (list, tuple)):
            raise PolicyViolationError("revoked_key_ids must be an array of 64-char lowercase hex strings")
        if len(revoked_raw) > MAX_REVOKED_KEY_IDS:
            raise PolicyViolationError(
                f"revoked_key_ids exceeds {MAX_REVOKED_KEY_IDS} entries"
            )
        revoked: set[str] = set()
        for entry in revoked_raw:
            # Strict ASCII full match — bytes.fromhex() tolerated internal whitespace.
            if not is_canonical_hex64(entry):
                raise PolicyViolationError(
                    f"revoked_key_ids entries must be 64-char lowercase hex, got {entry!r}"
                )
            if entry in revoked:
                raise PolicyViolationError(
                    f"revoked_key_ids contains a duplicate entry (non-canonical): {entry!r}"
                )
            revoked.add(entry)
        required_context = data.get("required_context")
        if required_context is not None and not isinstance(required_context, str):
            raise PolicyViolationError(
                f"required_context must be a string or null, got {required_context!r}"
            )
        return cls(
            policy_id=policy_id,
            epoch=epoch,
            allowed_suites=frozenset(allowed),
            retired_suites=frozenset(retired),
            archived_read_suites=frozenset(archived),
            revoked_key_ids=frozenset(revoked),
            required_context=required_context,
        )

    @classmethod
    def load(cls, path: str | Path) -> PeerPolicy:
        """Load a policy JSON file (size-bounded before parsing)."""
        return cls.from_dict(json.loads(read_bounded_json_text(path, "policy")))


def read_bounded_json_text(path: str | Path, what: str) -> str:
    """Read a UTF-8 JSON file, refusing files larger than `MAX_POLICY_JSON_BYTES`.

    The size check happens before the file content is read or parsed, so an oversized
    file cannot force unbounded memory use. Raises `PolicyViolationError`.
    """
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_POLICY_JSON_BYTES:
        raise PolicyViolationError(
            f"{what} file exceeds {MAX_POLICY_JSON_BYTES} bytes (got {size}); refusing to parse"
        )
    with p.open("rb") as fh:
        raw = fh.read(MAX_POLICY_JSON_BYTES + 1)
    if len(raw) > MAX_POLICY_JSON_BYTES:
        raise PolicyViolationError(f"{what} file exceeds {MAX_POLICY_JSON_BYTES} bytes; refusing to parse")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyViolationError(f"{what} file is not valid UTF-8") from exc
