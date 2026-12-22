# PQ-Envelope (`pqenv` v1): Authenticated Post-Quantum/Hybrid Envelope Specification

> **Status:** beta specification for PQ-Sentinel `pqenv` 0.3.0b2. Experimental; **not
> externally audited**. Use synthetic keys and synthetic data only; not for production
> keys or real traffic.
>
> This document specifies the single-message `PQEV1` envelope and the policy and
> admission semantics around it, as implemented in `pqenv/envelope.py`,
> `pqenv/combiner.py`, `pqenv/suites.py`, `pqenv/keys.py`, `pqenv/policy.py` and
> `pqenv/admission.py`. The streaming format `PQEV2` and the rest of the system
> (vault, signed policy, audit, queue, HTTP daemon, scanner, CLI) are specified in
> [SPEC_V2.md](SPEC_V2.md). Changes in this release: [CHANGELOG.md](CHANGELOG.md).

---

## 1. Purpose and positioning

`pqenv` v1 is a minimal, versioned, **sender-authenticated post-quantum/hybrid encryption
envelope** for asynchronous payloads, files, queued messages and cross-organization
transfers where transport TLS terminates at an intermediary (broker, gateway, object
store or archive).

- **Existing standards:** OpenPGP (RFC 9980) and CMS (RFC 9936 / RFC 10082) already
  standardize post-quantum and hybrid encryption and signatures. `pqenv` is an
  experimental, small-surface alternative without ASN.1 or OpenPGP's legacy packet
  grammar. It targets two gaps in minimalist tools: `age` intentionally omits sender
  signatures, and `draft-ietf-hpke-pq-05` omits HPKE `Auth` mode.
- **No custom cryptographic primitives.** `pqenv` composes published standards only:
  FIPS 203 ML-KEM, FIPS 204 ML-DSA, the NIST SP 800-227 Section 4.6.2 KDF combiner, NIST
  SP 800-38D AES-256-GCM, RFC 8439 ChaCha20-Poly1305, RFC 7748 X25519/X448, RFC 8032
  Ed25519/Ed448, FIPS 186-5 P-384/ECDSA and FIPS 202 SHA-3. All primitives are provided by
  the `cryptography` library (OpenSSL).

---

## 2. Closed suite registry

Crypto agility without a-la-carte mixing: a suite fixes every algorithm.

| `suite_id` | Name | KEM | KDF combiner | AEAD | Sender signature | Signature security claim |
|---|---|---|---|---|---|---|
| `0x0001` | `hybrid-mlkem768-x25519` *(default)* | ML-KEM-768 + X25519 | HKDF-SHA3-256 | AES-256-GCM | ML-DSA-65 + Ed25519 | Hybrid EUF-CMA (not quantum SUF-CMA, cf. RFC 10073) |
| `0x0002` | `hybrid-mlkem1024-p384` | ML-KEM-1024 + ECDH-P384 | HKDF-SHA3-384 | AES-256-GCM | ML-DSA-87 + ECDSA-P384 (fixed 96-byte `r\|\|s`) | Hybrid EUF-CMA (not quantum SUF-CMA, cf. RFC 10073) |
| `0x0003` | `pqonly-mlkem1024-cnsa2` | ML-KEM-1024 | HKDF-SHA3-384 | AES-256-GCM | ML-DSA-87 | PQ-only SUF-CMA (FIPS 204) |
| `0x0004` | `hybrid-mlkem1024-x448-chacha20` | ML-KEM-1024 + X448 | HKDF-SHA3-384 | ChaCha20-Poly1305 | ML-DSA-87 + Ed448 | Hybrid EUF-CMA |

Suite resolution is strict: `get_suite` returns only the registry `SuiteSpec` instances
and raises `ValueError` for anything else (a non-registry or modified `SuiteSpec`,
`True`/`False`, Unicode digits, non-canonical hex or decimal text). Key objects pin the
registry instance, and signing, verification, encapsulation and decapsulation dispatch on
that registry suite, so a key whose `suite` attribute is swapped after construction raises
`KeyValidationError` rather than skipping the classical signature check.

---

## 3. Key representation and domain separation

1. **Seed-only private keys:** ML-KEM private keys are stored and loaded only as 64-byte
   FIPS 203 seeds; ML-DSA private keys only as 32-byte FIPS 204 seeds. Expanded
   decapsulation keys are rejected (mitigating the attacks described in ePrint 2024/523).
2. **Suite and role pinning:** every key object binds exactly one suite and one role
   (`"encrypt"` or `"sign"`). Cross-suite and cross-role use is rejected. The bound suite
   must be the registry definition (a non-registry `SuiteSpec` raises
   `KeyValidationError`; an equal copy is normalized to the registry object). A keypair's
   `public` must be of the matching public-key type with the same suite. `repr()` of a
   keypair does not show private material.
3. **Deterministic key ids (32 bytes):**
   ```
   key_id = SHA3-256("pqenv-v1-keyid" || u16_be(suite_id) || ascii(role)
                     || u32_be(len(pk_pq)) || u32_be(len(pk_cl)) || pk_pq || pk_cl)
   ```
4. **Role validation at API boundaries:** `seal_envelope`, `open_envelope`, `seal_stream`
   and `open_stream` check key types with `isinstance` on entry and raise
   `KeyValidationError` (a `PQEnvError`) on role confusion, for example an
   `EncryptionKeyPair` passed as `sender`.
5. **Strict key-file parsing:** non-canonical base64url, bool/float `suite_id` and
   malformed `key_id` hex are rejected with `KeyValidationError`. Files over 1 MiB,
   duplicate JSON keys, deep nesting and huge integers are refused with typed errors
   before or during a bounded parse.

---

## 4. Binary wire format (`PQEV1\x00`)

All length prefixes and integers are big-endian unsigned. Any unknown `suite_id`,
non-zero `flags`, mismatched suite constant, oversized frame (default limit 16 MiB) or
trailing byte MUST be rejected before keys are used.

```
SIGNED_BODY:
  HEADER_BYTES:
    magic[6]         = "PQEV1\x00"
    suite_id[2]      = u16 BE
    flags[2]         = 0x0000
    sender_id[32]    = sender signing key_id
    recipient_id[32] = recipient encryption key_id
    context_len[2]   = u16 BE (0..1024)
    context[context_len]
    ct_pq_len[2]     = u16 BE (exact suite ML-KEM ciphertext length)
    ct_pq[ct_pq_len]
    ct_cl_len[2]     = u16 BE (exact suite classical ephemeral public key length; 0 for 0x0003)
    ct_cl[ct_cl_len]
  PAYLOAD_SECTION:
    ct_aead_len[4]   = u32 BE (>= 16, the AEAD tag length)
    ct_aead[ct_aead_len] = AEAD_suite(aead_key, aead_nonce, plaintext, aad = header_hash)
                       AEAD_suite = AES-256-GCM for 0x0001, 0x0002, 0x0003
                                    ChaCha20-Poly1305 for 0x0004
SIGNATURE_SECTION:
  sig_pq_len[2]      = u16 BE (exact suite ML-DSA signature length)
  sig_pq[sig_pq_len] = ML-DSA.Sign(sk_pq, SIGNED_BODY, context = "pqenv-v1-sig:" || u16_be(suite_id))
  sig_cl_len[2]      = u16 BE (exact suite classical signature length; 0 for 0x0003)
  sig_cl[sig_cl_len] = Classical.Sign(sk_cl, "pqenv-v1-sig-cl:" || u16_be(suite_id) || SHA3-256(SIGNED_BODY))
```

`header_hash = SHA3-256(HEADER_BYTES)` (see Section 5).

**Order of operations in `open_envelope`:** entry checks (below) -> strict bounded parse
-> policy check (retirement, revocation, context) -> suite, `sender_id`, `recipient_id`
and context match -> verification of **both** the ML-DSA and the classical signature
**before** KEM decapsulation -> combiner -> AEAD decrypt and tag check. Plaintext is
returned only after the AEAD tag has verified; a signature failure causes zero
decapsulation calls.

**Entry checks** (run before any parsing or cryptography, in all four functions
`seal_envelope`, `open_envelope`, `seal_stream`, `open_stream`):

1. **Policy required:** `policy=None` raises `PolicyViolationError`. The parameter still
   defaults to `None` for signature compatibility, but that default refuses.
2. **Key checks:** wrong-typed keys and keys whose suite is not the registry definition
   raise `KeyValidationError`.
3. **Input types:** `context`/`expected_context` must be `str`, `bytes`, `bytearray` or
   `memoryview` (else `EnvelopeFormatError`); a lone surrogate or an `expected_context`
   over 1024 bytes is also `EnvelopeFormatError`; non-bytes-like plaintext in
   `seal_envelope` is `EnvelopeFormatError`; the `max_bytes` cap is checked before the
   input is copied.

**Classical signatures:** new ECDSA-P384 signatures (`0x0002`) are normalized to low-S
(`s = min(s, n - s)`). Verification still **accepts high-S**, so envelopes produced by
earlier versions keep opening; consequently a party holding an old high-S envelope can
produce a byte-distinct twin with the same `header_hash` (admission deduplicates on
`header_hash`, Section 7). Verification requires a 96-byte ECDSA `sig_cl`, and an
**empty** `sig_cl` and `ct_cl` for the PQ-only suite.

**Error precedence:** with `policy=None` and malformed input, callers get
`PolicyViolationError` (not `EnvelopeFormatError`); with wrong-typed keys and malformed
input, `KeyValidationError`. With a valid policy and correctly typed inputs, each stage
raises its own typed error. Stage-distinct errors are deliberate for a parser library;
network-facing layers must map all `PQEnvError` subclasses to generic client errors (the
HTTP daemon does, [SPEC_V2.md](SPEC_V2.md) Section 8).

**Test vectors:** `vectors/test_vectors_v1.json` (`PQEV1`, suites `0x0001`-`0x0003`) and
`vectors/test_vectors_v2.json` (`PQEV1` and `PQEV2` for all four suites, plus a signed
policy) are replayed by the test suite against the current code.

---

## 5. Context-bound KDF combiner (NIST SP 800-227 Section 4.6.2)

```
header_hash = SHA3-256(HEADER_BYTES)
IKM         = ss_pq || ss_cl          (ML-KEM shared secret first; ss_cl empty for 0x0003)
salt        = header_hash
info        = "pqenv-v1-kdf" || u16_be(suite_id)
              || lp32(pk_pq) || lp32(ct_pq) || lp32(pk_cl) || lp32(ct_cl)
              || sender_id || recipient_id || header_hash
OKM (44 B)  = HKDF(hash = suite KDF hash, ikm = IKM, salt = salt, info = info)
aead_key    = OKM[0..32]
aead_nonce  = OKM[32..44]
```

`sender_id` is bound into both `header_hash` (AAD and salt) and the KDF `info`. Together
with encrypt-then-sign over the whole signed body, this is intended to defeat outer-packet
re-wrapping and surreptitious forwarding (re-signing someone else's ciphertext under a
different sender key). This is a design argument plus tests and a symbolic model, not a
computational proof.

---

## 6. Suite policy (`pqenv/policy.py`)

`PeerPolicy` holds `(policy_id, epoch, allowed_suites, retired_suites,
archived_read_suites, revoked_key_ids, required_context)` and is enforced at every seal
and open boundary.

- **Policy is required.** Local callers opt in explicitly with
  `PeerPolicy.default(policy_id="...")`. Services must take the policy from the admission
  store's route record, never from request input and never from `PeerPolicy.default()`
  ([SPEC_V2.md](SPEC_V2.md) Section 8).
- **Live mode (`archive_read=False`):** fails closed on any retired or unlisted suite,
  revoked key id or mismatched `required_context`, before decryption.
- **Archive read mode (`archive_read=True`):** permits reading historical envelopes only
  under suites listed in `archived_read_suites` (a subset of `retired_suites`; explicit
  per-suite opt-in) and returns an explicit warning. `required_context` and key
  revocation are enforced exactly as in live mode. Stream expiry checks are skipped in
  archive mode; this is deliberate, requires the explicit capability, and over HTTP needs
  the admin token, a reason and an audit event.
- **Tombstones:** only `retired_suites` and `revoked_key_ids` are irreversible. Re-adding
  a merely dropped (never retired) suite to `allowed_suites` is allowed; re-allowing a
  retired suite is rejected.
- **Kill switch:** `emergency_kill_switch(..., allow_archive_read=False)`; archive
  capability under a kill-switch policy is explicit opt-in.
- **Strict construction and bounds:** the constructor requires a canonical `policy_id`;
  an `int` (not `bool`) `epoch` in `1..2^63-1` (`MAX_POLICY_EPOCH`; out of range raises
  `PolicyViolationError`); `int` suite entries (lists rejected, a `set` normalized to a
  `frozenset`); canonical lowercase 64-hex revoked key ids (`InvalidKeyIdError`); and a
  `required_context` that is `None` or an encodable string. Parsed policies
  (`from_dict`/`load`) are bounded (at most 4096 revoked ids, at most 64 suites, no
  duplicates) and policy files over 1 MiB are refused before reading. Unknown suites in
  `PeerPolicy.default`/`retire_suite` raise `UnknownSuiteError` (a `PolicyViolationError`
  and `ValueError`).

---

## 7. Admission-facing semantics (`pqenv/admission.py`)

The envelope layer is stateless; deduplication and replay handling live in the admission
store.

- **Deduplication identity is the full 64-hex `header_hash`** of the ciphertext, never a
  caller-supplied id and never a truncated prefix. The deprecated `msg_id_hex` parameter
  is format-checked (non-empty, at most 128 characters, no control characters) but
  ignored for deduplication, conflict, quarantine, audit identity and results.
- **`PQEV1` is ciphertext-scoped:** re-sealing the same plaintext produces a new
  `header_hash` (fresh KEM randomness) and is admitted as a new message; only a
  byte-identical replay yields `DUPLICATE`.
- **Caller-asserted timestamps (known limitation):** `PQEV1` carries no signed
  timestamps. The `issued_at`/`expires_at` checks in `admit_bytes` are caller-asserted
  application metadata, not cryptographically bound. `PQEV2` headers do sign
  `issued_at`/`expires_at`, but `PQEV2` admission is not implemented.
- **`PQEV2` admission is fail-closed:** any `PQEV2` frame submitted to admission is
  rejected.
- **Rejections before authentication are counted, not chained:** a frame for a suspended
  route, and every rejection before the envelope authenticates (format error,
  sender/recipient/context mismatch, live-policy violation checked before any signature
  work, key mismatch, signature or decryption failure), increments an O(1) counter
  (`ROUTE_SUSPENDED`, `FORMAT_ERROR`, `POLICY_VIOLATION`, ...) and returns
  `audit_seq=None`; no hash-chain row is written, so unauthenticated traffic cannot
  exhaust a route's chain quota. Authenticated duplicates and accepted traffic use the
  per-route admission quota and are rolled up once it is full. Over HTTP these
  rejections return the generic reason `REJECTED_BEFORE_AUTHENTICATION` with `epoch` and
  `suite_id` null.
- **Typed inputs:** `now_utc`, `issued_at`, `expires_at` and `max_clock_skew` must be
  `int` (not `bool` or `float`; else `AdmissionError`); timestamps above `2^63-1` yield
  the `INVALID_TIMESTAMP` outcome.

---

## 8. Security claims and non-claims

Evidence vocabulary: "tested" means automated tests in `tests/`, run on one Windows 11
machine and in Linux containers. "Symbolic model" means a Tamarin model exists in `formal/`; whether and how it
was proved is stated only in [`formal/PROOF_REPORT.md`](formal/PROOF_REPORT.md). Nothing
here has been reviewed by anyone outside the project.

| Claim | Adversary | Evidence |
|---|---|---|
| **Harvest-now-decrypt-later payload confidentiality, hybrid suites** (`0x0001`, `0x0002`, `0x0004`) | Passive recorder plus a future quantum computer that breaks the classical OR the PQ KEM, not both; honest static recipient key | Composition argument (FIPS 203 + SP 800-227 combiner); tests; symbolic models with an idealized, perfectly binding KEM, which cannot show that binding `pk`/`ct` into the KDF is necessary. No computational proof. |
| **Payload confidentiality, PQ-only suite** (`0x0003`) | Passive recorder plus a future quantum computer | Holds only while ML-KEM-1024 is unbroken (single family). Symbolic model of the suite distinction: `formal/pqenv_v2_suite_class.spthy` (status in the proof report). |
| **Sender authenticity, context binding, anti-surreptitious-forwarding** | Active broker or network tampering with header, ciphertexts or context, or swapping signatures | Adversarial tests (including: a forged or mutated key suite cannot disable the classical check); symbolic models (status in the proof report). For `0x0003` authenticity rests on ML-DSA-87 alone. |
| **No live use of retired suites** | Active broker replaying retired-suite envelopes after a policy change | Policy tests; symbolic model (status in the proof report). |
| **Fail-closed policy enforcement** | Caller or HTTP path omitting the policy to bypass retirement, revocation or context | Tests show the policy check runs before any cryptographic call. |
| **Authenticated deduplication identity** | Broker or caller relabeling or squatting message ids to force dedup, conflict or quarantine outcomes | Admission and queue tests. No formal model of the `PQEV1` admission path exists. |

**Non-claims (out of scope):**

1. **No forward secrecy** against later compromise of the recipient's long-term
   decryption key (one-pass static-recipient envelope).
2. **No metadata privacy:** `sender_id`, `recipient_id`, `suite_id`, `context` and payload
   length are visible in the header.
3. **No replay state in the envelope layer** (the admission store provides
   deduplication, Section 7).
4. **No cryptographically bound `PQEV1` timestamps** (Section 7).
5. **No `PQEV2` admission path** (fail-closed).
6. **No protection against compromised endpoints** and no side-channel resistance claim
   for the Python code; primitives are delegated to `cryptography`/OpenSSL. **No
   memory-zeroization guarantee:** CPython keeps immutable copies of secrets; `wipe_bytes`
   clears only the `bytearray` it is given.
7. **No computational security proof** of the combiner or the composition; symbolic
   models only.
8. **No external audit and no production readiness.** The full non-claims list and the
   open design questions are in [SPEC_V2.md](SPEC_V2.md) Section 14.

---

## 9. Compatibility notes

**Unchanged from earlier prototype versions:** the `PQEV1` and `PQEV2` byte layouts, all
domain-separation strings, the suite registry, the KDF combiner, the
verify-before-decapsulate ordering, plaintext release only after authentication, and the
parser bounds. Envelopes produced by earlier versions still open (the test vectors are
replayed by the test suite).

**Caller-visible changes** in 0.3.0b1 (details in [CHANGELOG.md](CHANGELOG.md) and
[SPEC_V2.md](SPEC_V2.md) Section 13):

1. `seal_envelope`/`open_envelope`/`seal_stream`/`open_stream` require an explicit
   `policy` (`PolicyViolationError` otherwise).
2. Wrong-typed keys raise `KeyValidationError` instead of `AttributeError`.
3. `PeerPolicy.check_open(..., archive_read=True)` no longer bypasses `required_context`
   or revocation.
4. Admission deduplicates on the full `header_hash`; `AdmissionResult.msg_id_hex` and
   `InboxRecord.msg_id_hex` carry that hash.
5. Entry checks run before parsing (error precedence, Section 4).
6. `get_suite` and key constructors accept only registry suites (JSON `true` no longer
   means `0x0001`).
7. Context and plaintext type checks raise `EnvelopeFormatError` (an `int` context used
   to become NUL bytes); "Suite mismatch" messages changed shape.
8. New ECDSA-P384 signatures are low-S (verification unchanged);
   `verify_classical_message` rejects a non-empty `sig_cl` on the PQ-only suite and a
   non-96-byte ECDSA `sig_cl`.
9. Strict policy construction and bounds (Section 6); typed admission timestamps and
   counter-only pre-authentication rejections (Section 7).
10. CLI: `seal`/`open`/`stream-seal`/`stream-open` require `--policy`; secrets are never
    accepted as command-line arguments ([SPEC_V2.md](SPEC_V2.md) Section 10).

**Residual risks (documented, not fixed):** a `.pqtmp`/`.pqktmp` temp file can survive a
hard process kill or power loss (it carries the user-only ACL on Windows from creation;
`pqenv.find_stale_secret_temp_files` lists such files and never deletes them; no secure
erasure on SSD/Windows); stage-distinct parser errors before authentication (by design;
HTTP maps them to generic errors); caller-asserted `PQEV1` timestamps; ECDSA-P384
malleability of existing high-S signatures (no forgery impact identified, because the
ML-DSA component is SUF-CMA).
