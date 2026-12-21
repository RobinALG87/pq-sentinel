# PQ-Sentinel (`pqenv` v2): Architecture and Protocol Specification

> **Status:** beta specification for PQ-Sentinel `pqenv` 0.3.0b1. Experimental; **not
> externally audited**. Use synthetic keys and synthetic data only. No claim of
> "unhackable" or "quantum-proof" security is made; each control below states its threat
> model, objective, assumptions and evidence.
>
> Evidence vocabulary used throughout: "tested" means automated tests in `tests/` run on
> one Windows 11 machine; "UNVERIFIED" means not exercised on that machine; "symbolic
> model" means a Tamarin model in `formal/`, whose results are stated only in
> [`formal/PROOF_REPORT.md`](formal/PROOF_REPORT.md). Nothing here has been reviewed by
> anyone outside the project. Consolidated limitations: Section 12. Changes and migration
> notes: Section 13 and [CHANGELOG.md](CHANGELOG.md). Non-claims and open design
> questions: Section 14.

---

## 1. System overview

`PQ-Sentinel` (`pqenv` v2) extends the authenticated hybrid `PQEV1` envelope
([SPEC.md](SPEC.md)) into an experimental infrastructure-protection workbench designed
against:

- **Harvest-now, decrypt-later** attacks by a future cryptographically relevant quantum
  computer.
- **Forgotten legacy cryptography** in configuration and key material (RSA-1024, SHA-1,
  DES, MD5, TLS below 1.3, unencrypted private keys, missing hybrid PQ groups), found by
  static discovery.
- **Untrusted transport or broker interference:** reordering, equivocation, duplicate
  replay, poison-pill injection, downgrade signalling, partial cutover confusion and
  message-id squatting.
- **Operator or administrative compromise and policy rollback:** store-pinned admin trust
  anchors, signed epoch-monotonic route-bound policy bundles, an emergency suite kill
  switch, encrypted key vaults and a tamper-evident hash-chained audit log with an
  in-database head checkpoint.

The integrated test suite passes on the development machine (counts in the README). This
is not production readiness: the production prerequisites in Section 12 apply in full.

---

## 2. Cryptographic suites (`pqenv/suites.py`)

| Suite ID | Registry name | PQ KEM + classical KEM | PQ sig + classical sig | Combiner hash | AEAD | Intended role |
|---|---|---|---|---|---|---|
| `0x0001` | `hybrid-mlkem768-x25519` | ML-KEM-768 + X25519 | ML-DSA-65 + Ed25519 | SHA3-256 | AES-256-GCM | Default hybrid baseline |
| `0x0002` | `hybrid-mlkem1024-p384` | ML-KEM-1024 + P-384 | ML-DSA-87 + ECDSA-P384 | SHA3-384 | AES-256-GCM | CNSA-aligned hybrid |
| `0x0003` | `pqonly-mlkem1024-cnsa2` | ML-KEM-1024 | ML-DSA-87 | SHA3-384 | AES-256-GCM | PQ-only (CNSA 2.0 style) |
| `0x0004` | `hybrid-mlkem1024-x448-chacha20` | ML-KEM-1024 + X448 | ML-DSA-87 + Ed448 | SHA3-384 | ChaCha20-Poly1305 | Non-AES / non-NIST-curve alternative |

Private keys are persisted and loaded only as **seed-only** representations (64-byte FIPS
203 ML-KEM seeds, 32-byte FIPS 204 ML-DSA seeds), and every key is pinned to one suite and
one role (`"encrypt"` or `"sign"`). The pinned suite must be the **registry** `SuiteSpec`
instance: `get_suite` returns only registry instances, a non-registry spec raises
`KeyValidationError` at key construction, and sign/verify/KEM operations dispatch on the
registry suite, so a mutated key cannot skip the classical signature check. A keypair's
`public.suite` must be the same object, and keypair `repr()` hides private material.

**No memory-zeroization guarantee:** `wipe_bytes()` overwrites only the `bytearray` it is
given; CPython keeps immutable `bytes`/`str` copies of secrets (arguments, return values,
JSON text, `cryptography`/OpenSSL key objects) that cannot be wiped from Python.

---

## 3. Wire formats

### 3.1 `PQEV1` single-shot authenticated hybrid envelope (`pqenv/envelope.py`)

Layout: [SPEC.md](SPEC.md) Section 4 (`MAGIC = b"PQEV1\x00"`), for all four suites. Order
of operations in `open_envelope`: entry checks -> strict header parse ->
policy/revocation/retirement/context check -> verify **both** ML-DSA and classical
signatures **before** KEM decapsulation -> SP 800-227 Section 4.6.2 HKDF combiner -> suite
AEAD decrypt and tag verify.

Entry checks (before any parsing or cryptography; same for `seal_envelope`,
`open_envelope`, `seal_stream`, `open_stream`):

1. `policy=None` raises `PolicyViolationError` (tests use instrumented KEM and signature
   objects that would raise if touched).
2. Key roles are checked with `isinstance`; wrong roles raise `KeyValidationError`
   (including a crafted-`sender_id` role-swap attempt). Keys must carry the registry suite.
3. `context`/`expected_context` must be `str`/`bytes`/`bytearray`/`memoryview`, and
   non-bytes plaintext is refused (`EnvelopeFormatError`); the size cap is checked before
   the input is copied.
4. Error precedence: because these checks run before parsing, `policy=None` plus malformed
   input yields `PolicyViolationError` (deliberate).

New ECDSA-P384 classical signatures are **low-S**; verification still **accepts high-S**
for compatibility with existing `0x0002` envelopes, stream vectors and policy bundles
(whether to reject high-S is an open question, Section 14). `verify_classical_message`
requires a 96-byte ECDSA `sig_cl` and an empty `sig_cl` for the PQ-only suite.

### 3.2 `PQEV2` chunked authenticated streaming envelope (`pqenv/stream.py`)

For large files or telemetry streams, with **no plaintext released before the whole stream
authenticates**:

```text
HEADER_BYTES:
  magic[6]         = b"PQEV2\x00"
  suite_id[2]      = u16 BE
  flags[2]         = u16 BE (0x0000)
  sender_id[32]    = sender signing key id
  recipient_id[32] = recipient encryption key id
  msg_id[16]       = 128-bit message id (CSPRNG if omitted)
  issued_at[8]     = u64 BE UTC epoch seconds
  expires_at[8]    = u64 BE UTC epoch seconds (0 = no expiry; else > issued_at)
  chunk_size[4]    = u32 BE (4096..1048576)
  context_len[2]   = u16 BE (0..1024)
  context[context_len]
  ct_pq_len[2], ct_pq, ct_cl_len[2], ct_cl   (ct_cl empty for 0x0003)

CHUNK_RECORDS (>= 1; an empty input emits chunk_idx=0, is_final=1, pt=b""):
  chunk_idx[4]     = u32 BE (0, 1, 2, ...)
  is_final[1]      = u8 (0 on interior chunks, 1 on the last chunk)
  ct_chunk_len[4]  = u32 BE (16 .. chunk_size + 16)
  ct_chunk         = AEAD_suite(aead_key, chunk_nonce, pt, aad)
    where header_hash = SHA3-256(HEADER_BYTES)
          chunk_nonce = SHA3-256(base_nonce || u32_be(chunk_idx) || u8(is_final))[:12]
          aad         = header_hash || u32_be(chunk_idx) || u8(is_final)
          AEAD_suite  = AES-256-GCM (0x0001-0x0003) or ChaCha20-Poly1305 (0x0004)

SIGNATURE_SECTION:
  body_digest      = SHA3-256(HEADER_BYTES || u32_be(chunk_count) || all chunk records)
  sig_pq_len[2]    = u16 BE
  sig_pq           = ML-DSA.Sign(sk_pq, body_digest,
                                 context = "pqenv-v2-stream:" || u16_be(suite_id))
  sig_cl_len[2]    = u16 BE (0 for 0x0003)
  sig_cl           = Classical.Sign(sk_cl, "pqenv-v2-stream:" || u16_be(suite_id) || body_digest)
```

Note the asymmetry: ML-DSA signs `body_digest` with the domain string passed as the FIPS
204 **context** parameter; only the classical signature is computed over the
concatenation `"pqenv-v2-stream:" || u16_be(suite_id) || body_digest`.

Security invariants in `open_stream` (plus the entry checks of Section 3.1):

1. Policy, context, sequential `chunk_idx`, `is_final == 1` on the last record, zero
   trailing bytes, and **both** signatures over the whole stream are checked **before**
   KEM decapsulation. `required_context` and revocation are enforced in both live and
   `archive_read` modes. Stream expiry (`issued_at`/`expires_at`, which are signed) is
   enforced in live mode and skipped only under the explicit `archive_read=True`
   capability.
2. Verified plaintext chunks are written to a sibling temporary file (`.pqtmp`);
   `body_digest` is re-checked during the decryption pass, and the file is moved into
   place with `os.replace()` only after the final chunk authenticates. Both stream
   directions use the shared secret-file writer: exclusive temp creation, **fsync before
   `os.replace`**, and cleanup on **any** exit without publish, including
   `KeyboardInterrupt`/`SystemExit` (best-effort zero-fill through the still-open
   descriptor, close, unlink - only of a temp this call created). For `open_stream` the
   restrictive ACL is applied to the **empty** temp before the first plaintext byte;
   because the temp is renamed into place, the **published plaintext keeps a user-only
   DACL on Windows** (tested: protected DACL with one allow entry for the process-token
   user) and mode `0o600` on POSIX (UNVERIFIED). `seal_stream` (ciphertext output) does
   not apply the ACL. On Windows `open_stream` runs one `icacls` subprocess per call.
3. **Residual:** a process kill or power loss mid-decryption can leave a `.pqtmp` holding
   the authenticated-so-far plaintext prefix (it carries the user-only ACL from creation).
   There is no automatic sweep; `pqenv.find_stale_secret_temp_files(dir)` lists leftover
   `.pqtmp`/`.pqktmp` files and **never deletes**. Zero-fill is best effort: **no
   secure-erasure claim** on SSD/Windows, and no directory fsync after the replace.

### 3.3 `PQEV2` admission: fail-closed, not implemented

`AdmissionStore.admit_bytes` handles `PQEV1` only; `PQEV2` frames are rejected. No spec,
proof or test claim covers `PQEV2` admission.

---

## 4. Keystore vault (`pqenv/keystore.py`, `pqenv/keys.py`)

### 4.1 Vault format v2
- New seals use **`pqenv-vault-v2`** (`VAULT_FORMAT`). KDF: Argon2id (`memory_cost=65536`,
  `lanes=4`, `iterations=3`, `length=32`, 16-byte CSPRNG salt; adequacy of these
  parameters against external baselines is UNVERIFIED). AEAD: AES-256-GCM.
- **AAD** binds `format | suite | suite_name | role | key_id | pk_pq | pk_cl`, i.e. also
  the **public keys** and the **canonical suite name** (derived from the registry via
  `suite_id`, never trusted from the file). Missing `pk_pq`/`pk_cl` is rejected; a
  `suite_name` that disagrees with the registry is rejected. Public-key consistency is
  checked after decryption for both formats.

### 4.2 Legacy v1 load and migration
- `pqenv-vault-v1` files remain loadable, with the same consistency checks, and a
  successful v1 load emits a `UserWarning`. `change_vault_passphrase` re-seals a v1 vault
  as v2. There is no silent migration.

### 4.3 Passphrase policy (heuristic)
- At seal time: rejected if empty, whitespace-only, shorter than 12 **UTF-8 bytes** (for
  `str` and `bytes` alike, `MIN_PASSPHRASE_BYTES`), longer than 1024 UTF-8 bytes, not
  valid UTF-8, on a blocklist of common passphrases (case-insensitive), or a single
  repeated character (`KeystoreError`).
- At load time only the maximum is enforced, so older vaults stay openable.
- These thresholds are a design heuristic, **not** a NIST SP 800-63B claim.

### 4.4 Parsing and error hygiene
- Strict canonical base64url; integer-only KDF parameters (bool/float/str rejected); typed
  errors for Unicode, JSON and OS failures (`KeystoreError`, `KeyValidationError`; no raw
  `KeyError`/`ValueError`/`AttributeError`); no absolute paths in client-facing errors.
  Key and vault files are read with a bounded read (over 1 MiB refused before parsing);
  duplicate JSON keys are refused; deep nesting and huge integers give typed errors.

### 4.5 Save hygiene (atomic write and ACL)
- Plaintext key files, vaults and both `PQEV2` stream outputs go through **one** writer
  (`keys._SecretFileWriter`): exclusive temp creation (`O_EXCL`; cleaned up only if this
  call created it), **fsync before `os.replace`**, and restrictive ACL handling. On
  Windows: `icacls <path> /inheritance:r /grant:r <user>:F` (argument list, no shell)
  applied to the **empty** temp before any payload byte, failing closed on ACL failure
  (key files, vaults and decrypted `open_stream` output; not `seal_stream` ciphertext).
  `<user>` is the **process-token account** from `GetTokenInformation(TokenUser)`, not
  `USERNAME`/`USERDOMAIN`; a failed lookup fails closed with `KeyValidationError`.
  Cleanup also runs on `KeyboardInterrupt`/`SystemExit`.
- **Caveats:** principals with explicit (non-inherited) entries on the parent directory
  are not removed by `/inheritance:r`; the DACL does not protect against same-user
  processes; the DACL is not read back after `icacls`; POSIX `chmod 0o600` behavior is
  UNVERIFIED (mock-tested only); no directory fsync after the replace; a hard kill or
  power loss can leave a temp file (`find_stale_secret_temp_files` reports it); no secure
  erasure on SSD/Windows.

---

## 5. Signed policy, governance and kill switch (`pqenv/signed_policy.py`, `pqenv/policy.py`, `pqenv/admission.py`)

### 5.1 Signed policy format v2
- Bundle format **`pqenv-signed-policy-v2`**, domain strings `pqenv-v2-policy:` /
  `pqenv-v2-policy-sig:` / `pqenv-v2-policy-cl:`. The signed message includes a
  length-prefixed **`route_id`**, so a bundle for one route cannot be replayed on another.
- `sign_policy_bundle(..., *, route_id, ...)` requires `route_id` and
  `policy.policy_id == route_id`.
- `verify_policy_bundle(..., *, route_id, current_epoch=None, min_epoch=1, now_utc=None,
  max_clock_skew=300)` requires `route_id`; with `current_epoch` it requires
  `bundle.epoch > current_epoch` (no same-epoch equivocation); with `now_utc` it checks
  `issued_at` freshness within `max_clock_skew`. `issued_at` is bounded to u64; reason and
  route/policy ids have length and control-character bounds (typed errors).
- **v1 bundles are rejected** (`SignedPolicyError`, code `FORMAT_V1_REJECTED`); no silent
  migration.
- **Library default:** `verify_policy_bundle(current_epoch=None)` applies only the
  `min_epoch` check. The store path and the CLI always pass `current_epoch`. Making it
  required would be a breaking API change (open question, Section 14).
- **Admin key and signatures:** the admin key's suite must be the registry definition;
  signing with a non-registry key raises `SignedPolicyError("BAD_ADMIN_KEY")` and
  verifying with one raises `AuthenticationError` (the store records
  `BUNDLE_AUTH_FAILED`). Classical policy signatures use the envelope sign/verify
  helpers: ECDSA-P384 bundles are emitted low-S, high-S bundles still verify, and a
  hybrid admin key never skips the classical check. Bundle files over 1 MiB are refused
  (`BAD_BUNDLE`); the `reason` rejects control and unencodable characters
  (`BAD_REASON`).

### 5.2 Store-pinned admin authority
- `provision_route(..., *, admin_pub: SigningPublicKey, ...)` stores the admin public key
  and key id in the route row; it becomes the **only** trust anchor for
  `apply_signed_policy`. The initial `policy.epoch` must be **exactly 1** (prevents
  unsigned far-future epoch squatting) and `policy.policy_id == route_id`.
- `apply_signed_policy(route_id, bundle, admin_pub=None, ...)` verifies **only** against
  the store-pinned key; a passed `admin_pub` is a deprecated mismatch check, never a
  trust anchor. Route binding, strict epoch, `policy_id` continuity, `issued_at`
  freshness, revoked admin, tombstone, resurrection and context checks run against the
  live route inside `BEGIN IMMEDIATE` before the compare-and-set update.
- The admin key must differ from the route's sender key (`KeyValidationError`); a route
  id that already has a `PROVISION_ROUTE` event cannot be provisioned again. Epochs are
  bounded to `1..2^63-1`, and one update may raise the epoch by at most
  `MAX_EPOCH_STEP = 2^32` (`SignedPolicyError("EPOCH_JUMP_TOO_LARGE")`, recorded as one
  REJECTED event), so a single bundle cannot push a route to the ceiling and freeze its
  governance. Contiguous epochs are not required. Before the update, the live route row
  is checked against its latest chained route-state anchor (Section 6.2); a mismatch is
  rejected as `ROUTE_RECORD_INTEGRITY`.
- **Admin rotation is not supported** (reprovision only). Route rows without admin columns
  (created by early prototypes) fail closed with `NO_PINNED_ADMIN` until reprovisioned
  (checked by code reading; UNVERIFIED with a real legacy database).

### 5.3 Rejection auditing
- Every policy rejection on an **existing** route persists exactly one REJECTED audit
  event in its own transaction before raising. Rejection for an **unknown** route raises
  `AdmissionError` without an audit event (no route to attribute it to; prevents
  attacker-chosen route ids from filling per-route quotas). Governance rejections use the
  ledger's reserved security channel, so they stay chained even when the route's
  ordinary quota is full. **Governance acceptances** (`PROVISION_ROUTE`,
  `APPLY_POLICY`/ACCEPTED including the kill switch, `SUSPEND_ROUTE`, `RESUME_ROUTE`)
  bypass the per-route quota and are **always chained**; their volume is bounded by
  admin-signature or admin-token authority. Further REJECTED cases:
  `EPOCH_JUMP_TOO_LARGE`; `ROUTE_RECORD_INTEGRITY` on apply; a `RESUME_ROUTE`/REJECTED
  event with detail `ROUTE_STATE_INTEGRITY` when resume is refused on a tampered row.
  The four governance action names are reserved: the public `AuditLedger.append_event`
  rejects them on a store database.

### 5.4 Kill switch and archive semantics
- `emergency_kill_switch(..., *, route_id, reason, allow_archive_read=False, ...)`:
  `route_id` is required; archive capability is explicit opt-in.
- `required_context` is enforced in archive mode too (policy and envelope level). The
  stream expiry bypass in `archive_read` mode requires the explicit capability; over HTTP
  it requires the admin token, a reason and an audit event.
- Tombstones: only `retired_suites` and `revoked_key_ids` are irreversible.
- **Known limitation:** the kill switch is computed from a policy snapshot; operators must
  fetch the live policy with `get_route()` immediately before building it. Stale bundles
  are rejected by the strict epoch compare-and-set. Computing the emergency epoch inside
  the store would require the store to hold the admin private key, which it deliberately
  does not.

### 5.5 Canonical identifiers
- Route ids: 1-128 characters, no control characters, rejected (never truncated)
  otherwise (`validate_route_id`, shared by admission, audit and signed policy). The
  Unicode categories Cc, Cf, Cs, Zl and Zp are rejected (C0/C1 controls, bidi and
  zero-width characters, BOM, surrogates, line/paragraph separators); audit tokens use the
  same rule. Case folding and normalization of identifiers are not applied (open
  question). Sender, recipient and revoked key ids are normalized (outer whitespace
  stripped, lowercased) and must then be exactly 64 ASCII hex digits. Over HTTP, route
  ids starting with `_http` are reserved. Overlong audit tokens, counter buckets or
  `msg_id` metadata raise `AuditInputError` rather than being truncated.

---

## 6. Transactional admission and tamper-evident audit (`pqenv/admission.py`, `pqenv/audit.py`)

### 6.1 Admission identity
- SQLite WAL mode, `synchronous=FULL` and serialized `BEGIN IMMEDIATE` transactions
  (no check-then-act duplicate races).
- **Deduplication, conflict, quarantine and audit identity is the full 64-hex
  `header_hash`** of the ciphertext. The caller `msg_id_hex` is validated but **ignored**.
  `AdmissionResult.msg_id_hex` / `InboxRecord.msg_id_hex` carry the authenticated header
  hash.
- Re-sealing the same plaintext is a new message (fresh KEM randomness, new
  `header_hash`); only a byte-identical replay is `DUPLICATE`.
- Outcomes: `ACCEPTED`, `DUPLICATE`, `CONFLICT` (same header hash, different payload;
  quarantined), `INVALID` (rejected, with O(1) `invalid_rejection_counters`),
  `SUSPENDED`.
- **Caller-asserted `PQEV1` timestamps (known limitation):** the `issued_at`/`expires_at`
  checks in `admit_bytes` are not cryptographically bound.
- **Rejections before authentication are counted, not chained:** a frame for a suspended
  route returns `SUSPENDED` and increments bucket `ROUTE_SUSPENDED` before parsing. Every
  other rejection before the envelope authenticates - `FORMAT_ERROR`, `SENDER_MISMATCH`,
  `RECIPIENT_MISMATCH`, `CONTEXT_MISMATCH`, `POLICY_VIOLATION` (the live policy is checked
  with `check_open` before any signature work), `KEY_MISMATCH`, `AUTH_FAILED`,
  `DECRYPT_FAILED` - returns `INVALID` and increments the bucket of that name. All of
  these return `audit_seq=None` and write **no chain row**, so unsigned traffic cannot
  consume the route's chain quota. Residual: authenticated replays (`DUPLICATE`) and
  accepted traffic still use the per-route admission quota and are rolled up once it is
  full, so a captured valid envelope can saturate it; governance is unaffected (Section
  5.3). Callers must accept `audit_seq=None`.
- `max_clock_skew < 0` raises `AdmissionError`; `now_utc`, `issued_at`, `expires_at` and
  `max_clock_skew` must be `int`, not `bool`/`float` (`AdmissionError`); `now_utc` must
  lie in `0..2^63-1`; timestamps above `2^63-1` give `INVALID_TIMESTAMP`. Inbox and
  quarantine readers check SQLite storage classes (`AuditIntegrityError`).
- **Library trust boundary:** `now_utc` and `max_clock_skew` are caller-controlled on
  `admit_bytes`/`apply_signed_policy`; integrations must not expose them to untrusted
  callers.

### 6.2 Audit ledger integrity
- `AuditLedger`: SHA3-256 hash-chained `audit_events` table plus `audit_rollups` and
  `invalid_rejection_counters`. Rollups and counters are **outside the chain** (not
  tamper-evident). Rollups are bounded per route (`MAX_ROLLUP_KEYS_PER_ROUTE = 256`
  keys; further keys fold into an `_OVERFLOW` row), and admission rollups use a fixed
  reason key instead of the payload digest.
- **Payload digests:** chained ACCEPTED/DUPLICATE/CONFLICT events carry the **unkeyed**
  `SHA3-256(plaintext)` as `detail_hash`, and the HTTP admit and inbox responses carry it
  as `payload_sha3`. For low-entropy payloads this allows guess confirmation (open
  question, Section 14).
- **Route-state anchor:** every governance event stores, in its chained `msg_id_hex`
  field, `compute_route_state_digest` = SHA3-256 over the domain `pqenv-v1-route-state:`,
  length-prefixed `route_id`, `sender_id`, `recipient_id`, `expected_context`, `status`,
  the parsed policy's hash and `active_epoch`. Admission (snapshot and commit), policy
  apply and resume compare the live `routes` row with the latest anchor and fail closed
  with `AuditIntegrityError`; suspend always succeeds but does not re-anchor a tampered
  row (it writes an empty digest). The admin-pin columns have their own binding.
- **Databases created by earlier versions:** governance events written before route-state
  anchors existed carry `msg_id_hex=""`, so such routes have no anchor and the
  cross-check skips them; the first governance event after upgrading anchors whatever
  the row holds at that moment. Run `verify_chain` and inspect routes before the first
  governance action after an upgrade.
- **In-database head checkpoint:** a single-row `audit_head` table `(seq, head_hash)` is
  updated in the same transaction as each event insert; `next_seq`/`prev_hash` derive
  from the checkpoint (not `MAX(seq)`). Tail truncation and laundering appends are
  detected (tested). Older databases are migrated once on open; a missing checkpoint row
  on a non-empty chain fails closed with `AuditIntegrityError`.
- **`verify_chain`:** rejects non-INTEGER storage classes for numeric columns (via
  `typeof()`) and non-TEXT for text columns; every conversion or recompute failure maps
  to `valid=False` / `AuditIntegrityError`, never a raw `ValueError` or a false "valid";
  cross-checks the head checkpoint against the recomputed tail; checks `sqlite_sequence`;
  and compares every anchored route with its latest route-state anchor. It skips
  unanchored routes and rows whose `policy_json` does not parse (all loaders still fail
  closed on such rows).
- **Not externally anchored:** a database writer who rewrites the chain, the `audit_head`
  checkpoint and the `routes` row consistently still verifies (demonstrated for chain
  plus head by a test). The checkpoint raises the bar but does not replace an **external
  signed or witnessed head anchor, which a real deployment would need**.
- **Typed storage errors:** SQLite lock/busy errors map to the retryable
  `StoreBusyError`; stale open transactions are recovered on entry and rollback failure
  is explicit (a double fault raises a typed chained error). Nested use of
  `immediate_transaction` on one connection raises `NestedTransactionError`, and a
  failed COMMIT is rolled back and re-raised as `StoreBusyError` or `AuditInputError`.
  Multi-process contention and an interrupt during ROLLBACK are UNVERIFIED at OS-process
  level.

---

## 7. Adversarial queue gateway (`pqenv/queue_sim.py`)

Models an untrusted queue broker across `OutboxPublisher`, `SqliteInboxAdmitter` and
`QueueEndpoint`, with an in-memory `UntrustedQueueBroker`. The outbox database, the inbox
database and the broker are three independent stores; there is no distributed
transaction.

**Delivery contract - what the statuses do and do not mean** (open questions in Section
14):
- **`CONFIRMED` means the recipient inbox recorded (committed) the envelope digest. It
  does not mean the application applied the message.** The application effect is
  at-most-once: plaintext is returned only with the `ADMITTED` outcome (and kept in
  `QueueEndpoint.admitted`, which is unbounded); every `*_UNRESOLVED` and `DUPLICATE_*`
  outcome carries `plaintext=None`. A crash after the automatic confirm but before the
  application used the plaintext loses the effect.
- **Admit-vs-reissue race:** the endpoint's fence read, the inbox commit, the post-admit
  re-read and the confirm are four separate atomic steps across two databases. If an
  operator reissues the outbox row between the fence read and the inbox commit, the
  **superseded payload is admitted**; the race is detected and reported
  (`ADMITTED_UNRESOLVED`, row marked UNRESOLVED, no false `CONFIRMED`), not prevented. It
  needs only one consumer plus one operator reissue. The same logical message can
  therefore be admitted twice (old digest, then the reissued digest).
- A permanent rejection or exhausted retry of the outbox's own authentic bytes leaves the
  row `PUBLISHED`, and `recover_published` may re-inject it.

Mechanisms:
- **Digest identity:** inbox deduplication uses the **full envelope SHA3-256** plus a
  header-hash conflict check. The digest is looked up **before** `open_envelope`, so an
  exact redelivery of an admitted envelope is a typed `ReplayAdmissionError` even after a
  suite retirement or key rotation (no decryption, no dead-letter); the in-transaction
  re-check stays authoritative for races, and `contains_digest()` exposes the lookup.
  The broker `msg_id` is a display **label** only and never influences deduplication,
  admission or confirmation; invalid labels (empty, over 128 characters, C0/C1 controls,
  bidi or zero-width characters, line/paragraph separators) are **rejected at enqueue**
  with `AdmissionError`, and outcomes carry sanitized labels. Because verification
  accepts high-S ECDSA, an old `0x0002` envelope has a byte-distinct twin with the same
  header; the header-hash conflict check (not the digest) stops it being admitted twice.
- **Outbox relay and recovery:** `publish_pending` selects PENDING rows read-only,
  enqueues to the broker **outside any database transaction**, then marks them
  PUBLISHED with a `WHERE status='PENDING' AND envelope_sha3=? AND version=?`
  precondition. A broker quota rejection leaves rows PENDING (no loss).
  `recover_published(broker)` re-enqueues PUBLISHED rows but skips rows relayed to the
  **same broker object** within `horizon_s` (default 90 s, monotonic) and stops while the
  broker's remaining capacity is at or below `reserve_headroom` (default a quarter of
  `max_depth`); `force=True` overrides both. `reconcile_relay` publishes PENDING rows
  first, then recovers. Duplicates are absorbed by inbox digest deduplication and the
  consumer digest fence.
- **Digest/version fencing:** `mark_confirmed(msg_id, *, envelope_sha3, version, ...)`
  requires keyword-only digest and version and is a compare-and-set against the current
  PUBLISHED row (idempotent on an already CONFIRMED row with the same digest and
  version; stale digest/version/status and unknown ids raise `AdmissionError`).
  `authorize_reissue` reissues only PENDING/UNRESOLVED rows, validates the new envelope
  (`inspect_envelope`, suite match, digest must change) and increments
  `version`/`reissue_count` atomically. `enqueue_envelope(..., status=...)` accepts only
  `PENDING` and validates framing (`EnvelopeFormatError`) and suite (`AdmissionError`)
  before writing. Write methods return the row read inside their own transaction.
  `mark_unresolved` is **not** version-fenced (it can mark a newer reissued version);
  fencing it safely depends on an open design question about the UNRESOLVED lifecycle.
- **Endpoint fencing:** with an outbox attached, every frame's SHA3-256 must match the
  **current** outbox row before admission or confirmation (`REJECTED_UNKNOWN` /
  `REJECTED_STALE`; a PENDING row gives `DEFERRED` for the publish-crash window, never a
  dead-letter). `ADMITTED` confirms automatically; an exact redelivery that matches the
  current row gives `DUPLICATE_SAFE` plus an idempotent confirm (a crash between inbox
  commit and ack heals). On an **UNRESOLVED** row, a copy already in the inbox is acked
  as `DUPLICATE_UNRESOLVED` (never confirmed); bytes that match neither the row nor the
  inbox are `REJECTED_STALE`; anything the endpoint cannot classify is retained for at
  most `max_retention_attempts` polls (default 4 x `max_delivery_attempts`) and then
  dead-lettered as retention-exhausted. A stale copy already in the inbox is acked rather
  than dead-lettered (status stays `REJECTED_STALE`). A `QueueRetryableError` from
  `admit()` is checked against the inbox, and a write that actually landed is retained as
  `ADMITTED_UNRESOLVED` instead of being dead-lettered.
- **Leases, retry, dead-letter queue, quotas:** broker leases (default 30 s; finite and
  `0 <= lease_s <= 86400`) with expiry reclaim in `poll` and late-token rejection in
  `ack`/`defer`/`dead_letter`. Transient failures (policy, key, typed SQLite, unexpected
  `Exception`) defer with exponential backoff (`base * 2^(n-1)`, capped, exponent
  clamped) up to a bounded number of attempts (default 5), then `DLQ_EXHAUSTED`.
  **Retention polls** (PENDING window, UNRESOLVED retention, post-commit transient
  defers) do not consume that attempt budget. Permanent failures (format, tampering)
  dead-letter immediately; an exact replay **without** an outbox is acked (status
  `REJECTED_REPLAY`). Backoff values and endpoint `defer_base_s`/`defer_cap_s` must be
  finite and at most 86400 s (`QueueTimeBaseError`). Each broker latches **one** time
  source on first use - explicit `now` values (monotonic scale; wall-clock epoch values
  are rejected) or its own monotonic clock - and mixing them raises
  `QueueTimeBaseError`. With the default clock, ack/defer/dead-letter read the clock at
  call time, so a lease that ran out during admission makes the ack late and the
  `ADMITTED` outcome reports it. The consumer catches `Exception` (not `BaseException`),
  so poison pills are contained. Broker depth quota (default 1024) and DLQ depth quota
  (default 256) bound memory; when the DLQ is full the entry is dropped and the frame
  removed from the broker (reported in the outcome). Broker and endpoint history lists
  keep the newest `history_limit` entries (default 4096); `admitted` is not bounded. The
  demo's drain loops are bounded (64 iterations).
- **Thread safety:** every use of the outbox and inbox SQLite connections and every broker
  method is serialized by a `threading.RLock`, so the objects can be shared between
  threads (tested). `BEGIN IMMEDIATE` serializes writers per database; there is no lock
  across the two databases.
- **Typed errors:** `QueueRetryableError` (an `AdmissionError`) for transient
  SQLite/storage failures (catch it before `AdmissionError`); `IntegrityError` /
  `DatabaseError` become `AdmissionError`. A failed COMMIT is rolled back (a failing
  ROLLBACK raises `QueueRetryableError("connection state unknown")`), and a database
  that does not accept `journal_mode=WAL` is refused with `AdmissionError`. The demo
  driver uses no `assert` and runs under `python -O`.
- **Schemas:** outbox `pqenv-outbox-2`, inbox `pqenv-inbox-2`, tracked in
  `pqenv_queue_schema_meta`. Databases with older schemas are **rejected** with
  `AdmissionError` (create a fresh database); no silent migration.
  `SqliteInboxAdmitter` requires an explicit policy (`policy=None` raises
  `PolicyViolationError` at construction and assignment).
- **Stable public surface:** `run_adversarial_queue_demo(db_dir=None)`,
  `QueueDemoReport`/`to_dict()` top-level keys, the broker's adversarial hooks.
- **UNVERIFIED / residual:** real network and durable-broker semantics (all tests use the
  in-memory broker); real OS-process kill interleavings mid-transaction (crash windows
  are simulated at state level); the admit-vs-reissue race above (reported, not
  prevented); retention polls other than the UNRESOLVED branch are unbounded by design
  (they never dead-letter); the `recover_published` relay memory is per broker object and
  in memory only.
- **Formal model:** `formal/queue_outbox_v1.spthy` follows the code's step structure: a
  fence read of the outbox row, an inbox admit or replay lookup in the separate inbox
  database, a re-read of the outbox row, and then a confirm (or an unresolved/ack
  outcome) - not one atomic step. `formal/nc7_no_confirm_fence.spthy` is its negative
  control. Results: `formal/PROOF_REPORT.md`.

---

## 8. Authenticated HTTP daemon and web console (`pqenv/server.py`, `pqenv/console.py`)

A `ThreadingHTTPServer` speaking **plaintext HTTP**, intended for a loopback bind.
**Threat model:** untrusted clients on the loopback interface; the server holds key
material and policy authority. A non-loopback `--host` is accepted (containers need it),
but `create_server` logs a warning and the CLI prints a NON-LOOPBACK warning: on such a
bind the bearer token, the admin token and every payload, including decrypted inbox data,
cross the network unencrypted. IPv6 hosts bind with `AF_INET6` (`--host ::1` works); on
Windows the listener uses `SO_EXCLUSIVEADDRUSE` so another socket cannot co-bind the port.

- **Daemon trust model (by design):** any holder of the bearer token can have the daemon
  seal as any registered sender key (including an admin key), admit, and read admitted
  inbox payloads. End-to-end sender authentication does not extend through the daemon:
  there, "signed by X" means "a bearer-token holder asked the daemon to sign as X".
- **Server-held in-memory key registry (`ServerKeyRegistry`):** lock-protected registry of
  server-held signing and encryption keypairs. Admin keygen stores private material
  server-side; responses return **public keys and key ids only**. Unknown key ids fail
  closed (`KeyValidationError`).
- **No private-key request fields:** a recursive check rejects with **403 before
  dispatch** any request containing a field with a private-key name (for example
  `sender_key`, `recipient_key`, `admin_key`, `signing_private`, `encryption_private`,
  `seed_pq`, `sk_cl`, `seed`, `sk`, `secret_key`), regardless of its value, or any field
  whose name contains `priv`, `seed` or `secret`; nesting deeper than 100 levels is
  rejected.
- **Tokens:** the bearer token and the admin token must each be 32-512 characters of
  visible ASCII (`[\x21-\x7e]`) with at least 10 distinct characters, and the admin token
  must differ from the bearer token; otherwise `create_server` raises `ValueError` before
  the data directory is created (CLI: exit 1; the message never contains the token). A
  generated default token is `secrets.token_urlsafe(32)` and is printed once to stdout by
  the CLI. Duplicate `Authorization`, `X-PQEnv-Token` or `X-PQEnv-Admin-Token` headers, or
  conflicting bearer values, give 400.
- **Separate admin token:** admin routes (provision, suspend, resume, policy apply, kill
  switch, keygen, admin keys) require **both** the bearer token and
  `X-PQEnv-Admin-Token` (constant-time `hmac.compare_digest`). Without a configured admin
  token, admin routes return **503**; the bearer token never implies admin rights.
  **Admin lockout:** 10 wrong admin tokens from one client IP within 60 s give 429 with
  `Retry-After`, and during that lockout **the correct admin token is refused too** (no
  success oracle); a missing admin header is not counted. Admin authentication failures
  are audited on `_http_admin`.
- **Store-sourced policy:** seal/open/admit take `route_id` plus server-held
  `sender_key_id`/`recipient_key_id`; **policy and context come from the store route
  record**, never from the request body and never from `PeerPolicy.default()`.
  `archive_read=true` requires the admin token, an explicit `reason` and an audit event.
  When the store returns `INVALID` or `SUSPENDED` with `audit_seq=null` (rejected before
  authentication, Section 6.1), the response carries the generic
  `reason = "REJECTED_BEFORE_AUTHENTICATION"` with `epoch` and `suite_id` null;
  authenticated rejections and successes keep their detail. Admit and inbox responses
  include the unkeyed `payload_sha3` (Section 6.2).
- **Provisioning:** admin-only; route ids starting with `_http` (case-insensitive) are
  refused with 400; takes server-generated key ids; builds the initial policy server-side
  (`PeerPolicy.default(policy_id=route_id, required_context=...)`, epoch exactly 1) and
  calls `provision_route(..., admin_pub=<registry-held public key>)`.
- **Policy apply / kill switch:** only `pqenv-signed-policy-v2` bundles, verified against
  the **store-pinned** key. The kill switch has two modes, neither accepting key material:
  (a) an external v2 bundle passed to `apply_signed_policy`; (b) server-sign mode
  (`retire_suite` + `reason`) using the registry-held admin key that matches the route's
  pinned `admin_key_id`, with `allow_archive_read` defaulting to false (an explicit
  `archive_reason` and an audit event are required to enable it).
- **Required `scan_root`:** `create_server(..., scan_root=...)` with `None` raises
  `ValueError`. UNC (`\\`, `//`) and device (`\\?\`, `\\.\`) targets are rejected before
  `resolve()` (no SMB contact); drive-relative paths (`C:foo`) are rejected; confinement
  uses `resolve()` + `is_relative_to(scan_root)` and is passed to the scanner as
  `confine_to`.
- **TLS probe endpoint:** exact lowercase `host:port` **allowlist**, **empty by default
  (403, disabled)**; invalid entries fail closed at startup. `allow_private_tls` defaults
  to false; `probe_tls_endpoint(..., allow_private=True)` is used only when the allowlist
  matches and `allow_private_tls=True` was set explicitly. SNI must equal the requested
  host; timeout capped at 10 s; at most 4 concurrent probes - a request while all slots
  are busy returns **503 `ServiceBusy`** with `Retry-After: 5`. The allowlist matches host
  **names**; the probe resolves once, pins the IP and refuses non-global addresses
  (Section 9), but name-to-IP agreement with the allowlist is not enforced.
- **Strict framing:** every `Transfer-Encoding` is rejected; duplicate `Content-Length`
  gives 400; a `Content-Length` that is not `[0-9]+` gives 400; a POST without
  `Content-Length` gives 411; a body over 1 MiB gives 413. A GET/HEAD with a non-zero
  `Content-Length` or any `Transfer-Encoding` gives 400; HTTP/0.9 requests are refused;
  framework error pages (for example 501 for an unknown method) are JSON with the same
  security headers. **Every response with status >= 400** closes the connection. Error
  responses sent while request bytes are still unread use a **lingering close**: the
  server half-closes its write side and discards at most 2 MiB of input within 3 s, so
  the client receives the status instead of a reset. URL parse errors give 400.
- **Methods and route errors:** a POST to a public GET route (`/`, `/console.js`,
  `/console.css`, `/health`) gives **405** with `Allow: GET`; null or non-string values in
  typed string fields give 400; an invalid keygen `suite` or kill-switch `retire_suite`
  gives 400 `BadRequest` (the value is not echoed); a 404 echoes at most 200 characters of
  the path; client-facing error messages are path-redacted and capped at 300 characters.
- **Host validation:** the Host header and absolute-form authority must match the bound
  host, `localhost` or the actual port. On a wildcard bind only `localhost`, `127.0.0.1`
  and `[::1]` with the actual port are accepted; a literal wildcard Host value is
  refused.
- **Rate limiting (two tiers):** failures are tracked per (client IP, keyed hash of the
  presented credential) and in an aggregate per IP (not per IP:port, so reconnecting does
  not bypass it); sliding 60 s window, 10 failures give a 60 s lockout (429 with
  `Retry-After`); at most 1024 tracked clients (oldest evicted); success clears history.
  **Bearer tier (default):** during a lockout a request with the **correct** bearer token
  is still served, so guesses from one IP cannot lock the legitimate client out; the
  trade-off is that the lockout does not stop the correct token.
  `serve --strict-auth-lockout` (`create_server(strict_auth_lockout=True)`) refuses the
  correct bearer token too. **Admin tier:** always refuses the correct admin token during
  a lockout. Clients behind one NAT share the aggregate counter.
- **Read bounds:** request line and headers must arrive within **5 s**, and the whole
  request within the per-request read deadline (default 15 s, monotonic; trickled bytes
  cannot extend it), else **408**; the header deadline also bounds idle keep-alive
  connections. At most 32 concurrent handlers (excess connections closed); at most 4
  concurrent TLS probes; connection abort/reset/timeout tracebacks are suppressed.
- **Console and CSP:** console CSP `default-src 'none'; script-src 'self'; style-src
  'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none';
  frame-ancestors 'none'` - **no `unsafe-inline`**. Console JavaScript and CSS are public
  static routes `GET /console.js` and `GET /console.css` (no secrets). Other responses
  carry `default-src 'none'`; responses also send `Referrer-Policy: no-referrer` and
  `Cross-Origin-Resource-Policy: same-origin`. The console has no private-key fields, uses
  key ids, sends `X-PQEnv-Admin-Token` only on admin routes and escapes all dynamic
  values. The health endpoint reports `scan_root_confined`, `tls_probe_enabled`,
  `admin_routes_enabled` and the service version.
- **Error containment:** unexpected errors produce generic messages (no exception text);
  typed markers for 400/403/405/408/411/413/429/503. Authentication-failure events use
  the reserved route id `_http_security` and admin authentication events `_http_admin`,
  so attackers cannot consume real per-route quotas; repeated identical security events
  are throttled and the next recorded event carries `suppressed_before=N`.
- **`GET /api/v1/audit/verify`:** at most one full chain verification at a time, result
  cached process-wide for 5 s; the response reports `verified_age_seconds` and
  `max_cache_seconds`, so a tamper can be reported up to 5 s late.
- **Deployment blockers (not solved):** the key registry is **in memory only - all
  server-held keys are lost on restart**; production key custody, rotation and HSM
  support are not addressed (admin rotation is reprovision-only). Admin tokens are
  supplied with `serve --admin-token-file` or `PQSENTINEL_ADMIN_TOKEN`; without one, admin
  routes are disabled (503) with a stderr warning.
- **UNVERIFIED at the HTTP layer:** a full allowlisted `allow_private_tls=True` loopback
  TLS handshake through the endpoint (the probe function itself is tested); waiting out
  the 60 s lockout end to end (the limiter is unit-tested); the handler cap under 33+
  concurrent clients; dynamic XSS testing of the console in a browser (static escaping
  pattern checked); real symlink/junction walks over HTTP; a browser-based DNS-rebinding
  chain.

---

## 9. Infrastructure scanning and TLS probing (`pqenv/posture.py`, `pqenv/tls_probe.py`)

- **Linear parsing:** configuration files are scanned line by line with literal
  alternations only (no ambiguous regular-expression quantifiers); regression tests cover
  previously quadratic inputs. Per-file work is bounded by `max_lines_per_file` (default
  1,000,000) and `max_file_bytes`, with a `SCAN-TRUNCATED-LINE-CAP` finding on
  truncation. Private-key parsing is capped per file
  (`scan_path(..., max_private_key_parses_per_file=4)`, `SCAN-TRUNCATED-KEY-CAP` when
  hit). There is **no per-scan budget**, so a tree of many key files is still CPU-heavy.
  `.conf`/`.yaml` lines split on LF only. A malformed or unreadable file does not abort
  the scan: X.509 and PEM parse failures become `X509-UNPARSEABLE` /
  `PEM-BLOCK-UNPARSEABLE` (MEDIUM), other per-file errors `SCAN-FILE-ERROR` (MEDIUM);
  `FileNotFoundError` is still raised for a missing target and `ValueError` for a bad
  profile. A scan that inspected no file reports `SCAN-NOTHING-INSPECTED` (INFO); its
  score is not a verified posture.
- **Comment handling per configuration family:** nginx/Caddy `#`, YAML `#` plus
  null-literal cleaning, TOML `#`; detection runs on active lines only. Covers Caddy
  `tls_protocols tls1.x`, space syntax (`TLS 1.x`, `SSL 3.0`) and legacy PEM
  `Proc-Type:`/`DEK-Info:` headers. TLS 1.2 + 1.3 dual stack is `CFG-TLS12-DUAL-STACK`
  (MEDIUM); TLS 1.2 only is `CFG-TLS12-CLASSICAL` (HIGH) - a design choice, open to
  review. The `readiness_score` formula is a heuristic.
- **Walk confinement:** Windows reparse points/junctions are skipped during recursive
  walks (`FILE_ATTRIBUTE_REPARSE_POINT` + `S_ISLNK`, fail-closed on `lstat` errors);
  directories and files are deduplicated by `(st_dev, st_ino)`; every collected file is
  re-validated with `resolve().is_relative_to(root)` immediately before reading
  (`confine_to`, default the resolved target directory); CBOM assets are deduplicated by
  resolved identity. Files are **read through a file descriptor** whose identity is
  checked against the walk-time and `lstat` identity (`fstat`); a file that cannot be
  stat-ed or read, is not a regular file, or changed between checks is skipped with
  `SCAN-SKIPPED-UNSTATABLE` / `-UNREADABLE` / `-NOT-REGULAR` / `-CHANGED` (INFO); walk
  errors are `SCAN-WALK-ERROR` (INFO); `SCAN-SKIPPED-OVERSIZED` means oversized only. On
  filesystems that report `st_ino == 0` the identity check cannot be applied. An explicit
  single-file target that is itself a symlink is still scanned. Junction handling is
  tested; the symlink skip path is UNVERIFIED on the development machine (no symlink
  privilege).
- **Format integration:** recognizes `pqenv-vault-v1`/`v2` and
  `pqenv-signed-policy-v1`/`v2` artifacts. Files with extensions in `JSON_EXTENSIONS`,
  including `.pqk`, are parsed as JSON. The CBOM `serialNumber` is a deterministic UUIDv5
  per (target, profile, generated_at); the tool version is the installed `pqenv` package
  version (`"unknown"` when run from an uninstalled source tree).
- **TLS probe (`probe_tls_endpoint`):** keyword-only `allow_private: bool = False`. By
  default only **globally reachable unicast** addresses are probed; loopback, private,
  link-local, unspecified, reserved, CGNAT, multicast, site-local (`fec0::/10`),
  documentation/benchmarking ranges and the IPv4-mapped forms of all of these are refused
  **before connecting** (tested: zero connections on a counting listener). A resolved
  address that does not parse is refused even with `allow_private=True`. The name is
  **resolved once** and every connection goes to that pinned IP (SNI and the reported
  `host` unchanged). `timeout` is **one overall deadline** across resolution and all
  handshake stages; a slow endpoint may yield `tls12_fallback_accepted=None` with
  `TLS-PROBE-BUDGET-EXHAUSTED` (INFO). A port outside 1..65535, a bool port or a
  non-finite / non-positive timeout raises `ValueError` (the CLI limits `--timeout` to
  (0, 120], the HTTP endpoint to 10 s); invalid host strings give
  `TLS-PROBE-TARGET-INVALID`. Expected network and certificate-parse errors return a
  structured `TlsProbeResult` with `probe_error` set. Cipher classification uses the
  local OpenSSL cipher table (names unknown to another OpenSSL build fall back to
  substring rules). An ambiguous TLS 1.2 fallback result is `None`, not false safety.
  Malformed leaf DER gives `TLS-CERT-UNPARSEABLE` with handshake information preserved.
  `pq_kex_probed` is always `False`, and the `epistemic_note` says so (TLS 1.2 client
  minimum, default key-exchange groups only, single deadline, resolver thread).
- **Residual:** no identity check on `st_ino == 0` filesystems; on timeout the resolver
  helper thread can keep running until the OS resolver returns (daemon thread; does not
  block exit); the HTTP allowlist matches host names, so an allowlisted name that
  resolves to an internal address is probed when `allow_private_tls` is set; the POSIX
  FIFO / `O_NOFOLLOW` path is tested only on POSIX (skipped on the development machine);
  weak-token context rules and the nginx/Caddy tokenizer are heuristics;
  `/api/v1/posture/scan` returns absolute server paths to bearer-token holders; the
  protocol-refusal reason allowlist was validated against one OpenSSL build only
  (elsewhere it degrades to `None`); a true `ECONNREFUSED` on Windows loopback is
  UNVERIFIED (the stack times out).

---

## 10. CLI (`pqenv/cli.py`)

- **Explicit policy required:** `seal`/`open`/`stream-seal`/`stream-open` take a
  **required** `--policy` (omission: parser error, exit 2); the policy is always loaded
  with `PeerPolicy.load(...)`. The only exception is `bench`, which uses an explicit
  `PeerPolicy.default(policy_id="bench-local-explicit")` to measure raw suite overhead.
- **Route-bound policy commands:** `policy-sign` requires `--route-id`; without
  `--policy` it signs an explicit `PeerPolicy.default(policy_id=route_id, epoch=1)` and
  announces that on stderr. `policy-verify` requires `--route-id`, `--current-epoch`
  (strict `bundle.epoch > current_epoch`) and `--max-clock-skew` (for `issued_at`
  freshness). `policy-killswitch` requires `--route-id` and exactly one of
  `--policy`/`--bundle`; `--allow-archive-read` is explicit opt-in (default false) with a
  stderr warning; using `--bundle` as the snapshot source prints a stale-snapshot warning.
  `policy-apply --db --route-id -i <v2 bundle>` applies a bundle with **store-pinned**
  admin trust; the CLI has no caller-supplied trust anchor.
- **Provisioning:** `admit-provision` requires `--admin-pub` and `--policy`; the store
  enforces initial epoch 1, `policy_id == route_id` and an admin key different from the
  sender key (`--admin-pub` equal to the sender key exits 1).
- **Deprecated caller message id:** `admit-deliver` keeps `--msg-id`/`--msg-id-hex` as a
  deprecated alias - a stderr warning is printed and the value is validated but ignored.
- **No secrets on the command line:** `--passphrase`, `--old-passphrase`,
  `--new-passphrase`, `--token` and `--admin-token` are **refused at parse time** (exit 2)
  with a message naming the alternatives: `--passphrase-file`, `--old-passphrase-file`,
  `--new-passphrase-file`, `--token-file`, `--admin-token-file` (preferred); environment
  variables `PQENV_PASSPHRASE`, `PQENV_OLD_PASSPHRASE`, `PQENV_NEW_PASSPHRASE`,
  `PQSENTINEL_TOKEN`, `PQSENTINEL_ADMIN_TOKEN` (stderr warning; value never echoed); or the
  interactive prompt.
- **Plaintext-export warnings:** `keygen` and `vault-open` print UNENCRYPTED-at-rest
  warnings to stderr.
- **`keyinfo`:** recognizes `pqenv-key-v1`, `pqenv-vault-v1` (with `legacy: true`) and
  `pqenv-vault-v2`; a missing or invalid `suite_id` gives `KeyValidationError`, not a
  traceback.
- **`serve`:** `--scan-root` defaults to the resolved `--data-dir` (which must exist:
  otherwise exit 1 with `I/O failure: Configured scan_root does not exist
  (FileNotFoundError)`); tokens come from `--token-file`/`PQSENTINEL_TOKEN` and
  `--admin-token-file`/`PQSENTINEL_ADMIN_TOKEN`; without an API token a one-time token is
  generated and printed to **stdout** (in a container it ends up in `docker logs`);
  without an admin token all admin routes are disabled (503) with a stderr warning; a
  token below the strength floor or admin == bearer exits 1 without printing the token;
  token files have a BOM and surrounding whitespace stripped; repeatable
  `--tls-allowlist host:port` (default empty = probe disabled); `--allow-private-tls`
  (default false, stderr warning); `--strict-auth-lockout` (opt-in); a non-loopback
  `--host` prints a NON-LOOPBACK warning.
- **`tls-probe`:** `--allow-private` (default false, stderr warning); `--port` must be
  1..65535 and `--timeout` finite and in (0, 120] (else exit 2); `--timeout` is one
  overall deadline.
- **Text output:** human-readable `posture-scan` and `tls-probe` output strips control
  and bidi characters from titles, details and paths (JSON output unchanged); a scan that
  inspected nothing prints a `SCAN-NOTHING-INSPECTED` banner on stdout and a warning on
  stderr.
- **`stream-open`:** help text states that the `-o` output keeps a user-only DACL on
  Windows (Section 3.2).
- **Errors and exit codes:** expected errors (`PQEnvError`, `JSONDecodeError`,
  `KeyError`, `TypeError`, `ValueError`, `OSError`) become one-line errors with exit 1
  (OS error messages are path-free); unexpected exception types propagate with a
  traceback so bugs stay visible. Exit codes: 0 success, 1 clean error, 2 parser error
  or refusal.

**UNVERIFIED:** serving many real requests through the CLI-started daemon (the README
walkthrough starts it and requests `/api/v1/health`; the HTTP test suite exercises real
loopback servers created through `create_server`); interactive prompts (no terminal in
test runs); effectiveness of the Windows ACL on plaintext key exports beyond the tested
DACL shape; OS-level visibility of process arguments and same-user readability of
environment variables (file input is the recommended path).

---

## 11. Formal verification status

**Single source.** [`formal/PROOF_REPORT.md`](formal/PROOF_REPORT.md) is the only place
that states Tamarin results: which lemmas were verified, falsified or are still PENDING,
with which tool version, and for which file hash. This document states no results.

**Model files in `formal/` (by file, not by result):**

- `pqenv_v1.spthy` - `PQEV1` envelope (baseline model).
- `pqenv_v2.spthy` - an earlier `PQEV2` model that **diverges from the implemented stream
  construction** (it models a per-chunk KEM and a `PQEV2` admission path that does not
  exist); kept as a baseline.
- `pqenv_v2_hardened.spthy` - the `PQEV2` stream as implemented, hybrid suites
  (confidentiality, whole-body integrity, anti-surreptitious forwarding, chunk position
  binding, retirement and revocation, reachability).
- `pqenv_v2_suite_class.spthy` - hybrid suites versus the PQ-only suite `0x0003`,
  including that hybrid authentication needs both families and that hybrid signatures
  cannot be stripped.
- `signed_policy_v2.spthy` - signed policy v2 and store-side apply (pinned admin
  identity, content authenticity, route binding, epoch step, `policy_id` continuity).
- `queue_outbox_v1.spthy` - outbox, inbox and consumer with the split fence read / inbox
  admit or replay / re-read / confirm steps (Section 7).
- `queue_outbox_v1_digest_reuse.spthy` - a digest-reuse variant generated from an earlier
  revision of the queue model; **stale and not run**.
- Negative controls, each removing one guard from a positive model:
  `nc1_no_sender_id`, `nc2_no_context`, `nc3_no_retire_check`, `nc4_no_replay_guard`
  (baseline models); `nc5_attacker_admin`, `nc6_cross_route_replay`, `nc8_same_epoch`
  (signed policy); `nc7_no_confirm_fence` (queue); `nc9_no_chunk_count` (a redundancy
  probe, expected to verify); `nc10_no_revocation_check`, `nc11_no_classical_sig_check`,
  `nc15_no_final_flag_binding` (stream and suite models).

**What symbolic results can and cannot support (whatever the runs show):**
- **Model versus code.** Each model abstracts the code; agreement between model and
  implementation is a manual argument, not machine-checked. Known gaps: the KEM is
  modelled as **ideal and perfectly binding**, so the models cannot show that binding
  `pk`/`ct` into the KDF is necessary; streams have one or two chunks; clocks (expiry,
  `issued_at`), archive mode, parser byte bounds, `.pqtmp` writes and seal-side policy
  are not modelled; the `PQEV1` **admission** path (header-hash deduplication in the
  SQLite store) has no model; there is no cross-protocol model of `PQEV1`, `PQEV2` and
  policy signing under the same keys; the policy model does not prove global epoch
  monotonicity, tombstone subset checks or admin-key revocation.
- **Negative controls show only that the specific guard each one removes is needed in
  that model.** They do not show that every guard in the code is necessary, and some
  guards have no control.
- **Symbolic, not computational.** Tamarin works in the Dolev-Yao model: no computational
  security proof of the combiner, and no statement about side channels, OpenSSL bugs,
  forward secrecy after theft of the static recipient key, or metadata privacy.
- **Not covered by any model:** the SQLite store itself (route-state anchor, epoch-step
  bound, quotas), the audit chain and rollups, the vault, the HTTP daemon and console,
  and the scanner and probe. These are covered by tests only.

---

## 12. Security and deployment limitations (consolidated)

**Evidence status:** automated tests on one Windows 11 machine; symbolic models with
results only in `formal/PROOF_REPORT.md`; **no independent review, no external audit, no
production readiness**. The test skips on the development machine are environment-gated
(symlink tests that need a privilege the machine lacks; a POSIX-only FIFO test), so those
paths are untested there.

**Prerequisites outside this software (must be addressed before any real use):**
1. **External signed or witnessed audit-head anchor** - the in-database checkpoint does
   not stop a database writer who rewrites chain and checkpoint consistently (Section
   6.2).
2. **Key custody** - production key custody, rotation and HSM support are not addressed;
   the HTTP key registry is in memory only; admin rotation is reprovision-only.
3. **Durable broker semantics** - queue evidence is against an in-memory broker only; a
   persistent DLQ, broker-side idempotency and real process-crash behavior are
   UNVERIFIED.
4. **OS controls** - key, vault and decrypted stream files get a user-only DACL from
   creation (the `seal_stream` ciphertext does not), but explicit ACEs on parent
   directories are not removed, POSIX mode behavior is UNVERIFIED, and same-user
   processes are not mitigated; leftover temp files after a hard kill need an operator
   sweep (`find_stale_secret_temp_files` lists them).
5. **TLS termination and transport** - the HTTP daemon speaks plaintext HTTP and is a
   loopback service; a non-loopback bind is warned about, not prevented.
6. **Operations** - backups, monitoring and incident runbooks (for example queue
   reconciliation with `recover_published` and UNRESOLVED rows) are not provided.
7. **Independent human cryptographic review** - has not happened and is a prerequisite
   for any real deployment.

**Documented residual risks (accepted in this beta):** `.pqtmp` remnants after a hard
kill (ACL-protected, reported by `find_stale_secret_temp_files`); caller-asserted `PQEV1`
admission timestamps; kill switch computed from a snapshot; stage-distinct parser errors
before authentication (library design; HTTP maps them to generic errors); scanner and
probe residuals (Section 9); ECDSA-P384 malleability of existing high-S signatures (new
signatures are low-S, verification accepts high-S); the queue admit-vs-reissue race
(reported as `ADMITTED_UNRESOLVED`, not prevented); authenticated replays can saturate a
route's admission quota; unkeyed payload digests in audit and HTTP responses;
databases from earlier versions are unanchored until their first governance event after
upgrading; a bearer-token holder can have the daemon sign as any registered sender;
archive capability remains an explicit opt-in that must be governed operationally.

**UNVERIFIED (not exercised on the development machine):** POSIX ACL/mode behavior; the
real symlink skip path and the POSIX FIFO path; real-broker and real process-kill queue
behavior; multi-process SQLite contention; the HTTP items listed in Section 8; the CLI
items listed in Section 10; migration paths for databases from early prototypes
(fail-closed by code reading); Argon2id parameter adequacy; passphrase thresholds (a
heuristic, Section 4.3). Memory zeroization is not UNVERIFIED but **not claimed**
(Section 2).

---

## 13. Migration notes (from earlier prototype versions to 0.3.0b1)

Earlier versions were never published; these notes are for anyone holding code, data or
scripts from them. A summary is in [CHANGELOG.md](CHANGELOG.md).

**API changes:**
1. `seal_envelope`/`open_envelope`/`seal_stream`/`open_stream`: explicit `policy`
   required (`None` raises `PolicyViolationError`). Local callers:
   `PeerPolicy.default(policy_id=...)`; services: store-sourced route policy only.
2. `provision_route(..., *, admin_pub: SigningPublicKey, ...)`: admin anchor required;
   initial epoch 1; `policy_id == route_id`; admin key different from the sender key;
   no re-provisioning of a route id.
3. `sign_policy_bundle`/`verify_policy_bundle`/`emergency_kill_switch`: keyword `route_id`
   required; `verify_policy_bundle` has strict `current_epoch`; kill-switch
   `allow_archive_read` defaults to false.
4. `apply_signed_policy(route_id, bundle, admin_pub=None, ...)`: verification uses the
   store-pinned key; `admin_pub` is a deprecated mismatch check.
5. `admit_bytes(..., msg_id_hex=...)`: caller id validated but ignored; deduplication on
   the full `header_hash`; `AdmissionResult.audit_seq` can be `None` for rejections
   before authentication; timestamps must be `int`.
6. Errors: wrong-typed keys raise `KeyValidationError`; overlong route ids and tokens
   raise `AuditInputError`; SQLite lock/busy raises `StoreBusyError` (audit) or
   `QueueRetryableError` (queue); `verify_chain` type confusion gives invalid /
   `AuditIntegrityError`; new `InvalidKeyIdError`, `UnknownSuiteError` (both
   `PolicyViolationError` and `ValueError`) and `NestedTransactionError`.
7. Suites and keys: `get_suite` and key constructors accept only registry suites; context
   and plaintext type checks raise `EnvelopeFormatError`; "Suite mismatch" message text
   changed; key and vault files over 1 MiB and duplicate JSON keys are refused;
   passphrase length is counted in UTF-8 bytes.
8. Policy: strict `PeerPolicy` constructor and list/file bounds; epoch ceiling `2^63-1`
   and `MAX_EPOCH_STEP = 2^32`; route ids reject Unicode Cc/Cf/Cs/Zl/Zp; key ids must be
   exactly 64 hex digits after trimming.
9. Queue: `mark_confirmed(msg_id, *, envelope_sha3, version, ...)` requires keyword-only
   digest and version; unknown ids raise `AdmissionError` (not `KeyError`);
   `enqueue_envelope` accepts only `status=PENDING` and validates framing and suite;
   `SqliteInboxAdmitter` requires an explicit policy and raises `ReplayAdmissionError` for
   exact replays even after retirement; new `contains_digest()`;
   `recover_published(..., horizon_s=None, reserve_headroom=None, force=False)`;
   `reconcile_relay` publishes first; `lease_s` and backoff bounds
   (`QueueTimeBaseError`); one time source per broker; bounded histories
   (`history_limit`); `QueueEndpoint` gains `max_retention_attempts`; non-WAL databases
   refused.
10. HTTP: `create_server` requires `scan_root` and gains `admin_token`, `tls_allowlist`,
    `allow_private_tls` and `strict_auth_lockout`; token strength floor and admin !=
    bearer; keygen is admin-only and returns public keys and key ids only; seal/open/admit
    take `route_id` plus key ids (key JSON request fields give 403); provision takes key
    ids and `expected_context`; new admin routes `POST /api/v1/policy/apply` and
    `POST /api/v1/admin/keys`; suspend/resume admin-only; new public `GET /console.js` and
    `GET /console.css`; new status codes (400 for GET/HEAD bodies, duplicate credential
    headers, typed fields, invalid suites and `_http*` route ids; 405 on public POST; 408
    for header/total deadlines; 503 `ServiceBusy` for a busy probe); generic
    `REJECTED_BEFORE_AUTHENTICATION` for pre-authentication admit rejections; cached
    `audit/verify`. No CLI command, flag or JSON key was removed or renamed in the final
    hardening round.
11. Scanner: `scan_path` gains keyword-only `max_lines_per_file`, `confine_to` and
    `max_private_key_parses_per_file`; new finding ids (Section 9); `scan_path` no longer
    raises for malformed or unreadable files; `probe_tls_endpoint` gains keyword-only
    `allow_private=False` (loopback/private targets are refused by default), raises
    `ValueError` for a bad port or timeout and treats `timeout` as one overall deadline;
    `TlsProbeResult` gains a defaulted `probe_error` field.
12. New typed errors are importable from their modules (`SignedPolicyError` from
    `signed_policy`; `AuditInputError`, `StoreBusyError` from `audit`;
    `QueueRetryableError` from `queue_sim`) and from the package root.
13. CLI: see Section 10 (required `--policy`, `--route-id`, `--current-epoch`,
    `--max-clock-skew`, `--admin-pub`; `policy-apply`; secrets refused on the command
    line; `--min-epoch` and `--no-archive-read` removed in favour of `--current-epoch` and
    `--allow-archive-read`).

**Database changes:**
- Audit databases: the `audit_head` checkpoint table is created and migrated
  automatically on open; an older database with a non-empty chain but no checkpoint row
  fails closed.
- Route rows without admin columns fail closed (`NO_PINNED_ADMIN`) until reprovisioned
  with `admin_pub`.
- Route-state anchors: no table change (one new index). Earlier databases have no anchors
  until their first governance event after upgrading (Section 6.2).
- Queue databases: older outbox/inbox schemas are **rejected** - create a fresh database;
  a database that cannot switch to WAL is refused.

**Format changes:**
- Signed policy: `pqenv-signed-policy-v1` bundles are rejected (`FORMAT_V1_REJECTED`);
  re-sign as v2 with `route_id`.
- Vault: new seals are `pqenv-vault-v2`; v1 files load with a warning; migrate with
  `change_vault_passphrase`.
- Wire formats (`PQEV1`/`PQEV2`): **unchanged**. New `0x0002` signatures are low-S; old
  high-S envelopes, streams and bundles still verify.

---

## 14. Non-claims and open design questions

### 14.1 What this software does **not** claim

1. **No forward secrecy** against a later compromise of the recipient's long-term
   (static) KEM private key: `PQEV1` and `PQEV2` are one-pass static-recipient
   constructions, so whoever later obtains that key can decrypt recorded traffic.
2. **No metadata privacy:** sender and recipient key ids, suite id, context and lengths
   are visible on the wire; the daemon, the queue and the audit log record route ids, key
   ids, timestamps and unkeyed payload digests.
3. **No side-channel resistance claim for the Python code.** Primitives come from
   `cryptography`/OpenSSL; the surrounding Python (parsing, comparisons outside
   `hmac.compare_digest`, combiner glue) is not constant-time, and no timing or cache
   analysis was done.
4. **No memory zeroization or secure erasure.** `wipe_bytes` clears only the `bytearray`
   it is given; CPython keeps immutable copies of secrets. Deleted or overwritten temp
   files may persist on SSDs, in filesystem journals or in backups.
5. **No computational security proof** of the KEM combiner or the composition. The
   combiner follows NIST SP 800-227 Section 4.6.2 by construction; the formal models are
   symbolic and use an ideal KEM (Section 11).
6. **The audit chain is not externally anchored** (Section 6.2). Rollup and counter
   tables are outside the chain.
7. **In-memory key registry:** the daemon's server-held keys exist only in process memory;
   there is no key custody, rotation or HSM story.
8. **In-memory broker:** all queue evidence is against `UntrustedQueueBroker`; no durable
   broker, no persistent DLQ, no distributed transaction between outbox and inbox.
9. **No end-to-end sender authentication through the daemon** (Section 8).
10. **No hybrid guarantee for the PQ-only suite `0x0003`:** its confidentiality and
    authenticity rest on ML-KEM-1024 and ML-DSA-87 alone.
11. **No external audit, no independent review, no production readiness.**
12. **"Unhackable" or "quantum-proof" are not claims of this project** in any form.

### 14.2 Open design questions

These are unresolved; feedback is welcome.

*Cross-cutting:*
- Should ECDSA-P384 verification reject high-S signatures (this would break roughly half
  of existing `0x0002` envelopes, vectors and policy bundles), or stay with
  normalize-on-sign?
- Is a new wire version warranted for the chunk-nonce construction and digest strength,
  or are the current limits acceptable as documented?
- What should `CONFIRMED` mean in the queue, and who holds the plaintext after a
  post-admit race?
- Which external anchor should the audit head use, and should any payload digest be kept
  - and under which key?
- Daemon trust model: may the bearer token sign as any sender (single-tenant trusted
  signer), or should credentials be per identity? Should a non-loopback bind be allowed
  at all, only with built-in TLS, or as today (plaintext with a warning)?
- May the scanner skip RSA key validation to bound CPU time?
- What should the readiness score be when nothing or only part of a tree was inspected,
  and how strict should the probe target policy be?
- Should the formal models use a weak-binding KEM abstraction?

*Wire, keys, files:* passphrase semantics; relaxing the user-only DACL on `stream-open`
output after publish, and whether stale temp files should be deleted automatically
rather than only reported; a mandatory `expected_context`; a native or HSM path for key
material (Python cannot zeroize); canonical chunking; directory fsync and its durability
cost on POSIX.

*Governance and audit:* kill-switch freshness versus offline signing; authority for
suspend/resume and admin rotation; tombstone scope for retired suites; equivocation
across more than one store; identifier Unicode policy (case folding, NFC); epoch
contiguity versus the bounded step `MAX_EPOCH_STEP = 2^32`; whether
`verify_policy_bundle(current_epoch=...)` should become required (a breaking API change).

*Scanner and probe:* CBOM granularity; severity of TLS 1.2 acceptance and dual stack;
which configuration dialects the scanner promises to understand; per-scan resource
budgets; active legacy-protocol probing and target consent; absolute paths in scan
reports and over HTTP; whether HTTP allowlist entries should pin IP addresses as well as
names.

*Queue:* the UNRESOLVED lifecycle (on which a version-fenced `mark_unresolved` depends);
classifying failures of authentic-digest frames that currently leave the row PUBLISHED;
retention and pruning (`admitted` plaintexts, outbox and inbox growth, whether a full DLQ
may drop an item); the two-database non-atomicity; relay scheduling; message identity
(digest versus header hash); whether "thread-safe via locks" is the intended contract;
whether per-logical-message at-least-once admission is acceptable or a message-level
fence is required.

*HTTP and CLI:* should the correct bearer token be refused during a lockout by default
(today only with `--strict-auth-lockout`); should the generated token stop being printed
to stdout; pinning the container base image by digest and adding a hashed lock file.

*Formal models and scope:* whether `0x0003` stays in the default allow-list; implementing
`PQEV2` admission or scoping it out; keeping `u32(chunk_count)` in the stream digest as
defence in depth (a redundancy probe suggests it adds no integrity in the model);
moving baseline models that no longer match the code out of `formal/`.
