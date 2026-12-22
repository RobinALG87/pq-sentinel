# Changelog

All notable changes to PQ-Sentinel (`pqenv`) are documented here. Versions follow
[PEP 440](https://peps.python.org/pep-0440/).

## 0.3.0b4 - 2026-12-22

Maintenance release. No change to wire formats, on-disk formats, APIs or CLI. **Not
externally audited.**

- Eliminated the `CryptographyDeprecationWarning: DSA is deprecated` stderr noise on
  every CLI invocation by resolving `dsa.DSAPublicKey` lazily through a shared helper
  (`pqenv.posture._dsa_public_key_types`), reused by `pqenv/tls_probe.py`. Added a
  regression test asserting clean CLI `--help` stderr.
- Added `macos-latest` (Python 3.12) to the GitHub Actions CI matrix alongside Ubuntu
  (3.12, 3.13, 3.14) and Windows (3.12).
- Formal models (`formal/`): closed 2 of the 5 previously `PENDING` Tamarin lemmas
  (no protocol rules or security statements changed).
  - `signed_policy_v2.spthy`: **11 of 11** lemmas verified in a single `--prove` run
    (3 s), closing `L1a_pinned_admin_identity` via inductive helper
    `helper_route_state_pins_admin`.
  - `queue_outbox_v1.spthy`: **21 of 21** lemmas verified in a single `--prove` run
    (75 s), closing `Q0f_superseded_payload_admitted_reachable` via `[heuristic=C]`.
  - Three items remain honestly `PENDING`: `L2b_anti_surreptitious_forwarding`,
    `L3_chunk_position_binding` (`pqenv_v2_hardened.spthy`), and
    `nc15_no_final_flag_binding.spthy`. See `formal/PROOF_REPORT.md` for SHA-256s and
    raw logs.

## 0.3.0b3 - 2026-12-22

Maintenance and community-readiness release. No change to wire formats, on-disk formats,
APIs or CLI. **Not externally audited.**

- `README.md`: refined the top notice for clarity (also updates the PyPI project page).
- Added `CONTRIBUTING.md` and GitHub issue templates (`design-or-proof-flaw`, `bug-report`,
  and private vulnerability reporting link).
- `pqenv/posture.py` and `pqenv/tls_probe.py`: import `cryptography`'s deprecated `dsa`
  module tolerantly so future removals do not break module loading.
- Updated GitHub Actions workflows to current major versions (`checkout@v7`,
  `setup-python@v7`, `upload-artifact@v7`, `download-artifact@v8`).

## 0.3.0b2 - 2026-12-22

Maintenance release. No change to wire formats, on-disk formats, APIs or CLI. **Not
externally audited.**

- The test suite now also passes on Linux (Python 3.12, 3.13 and 3.14). Six tests assumed
  Windows; no library defect was found. File mode `0o600` for saved keys and vaults, FIFO
  handling and symlink confinement are now tested on Linux.
- CI runs tests, types and lint on every push and pull request, and must pass before a
  release is uploaded to PyPI.
- `vectors/generate_vectors.py` works again (it did not pass the mandatory policy). It has
  an `--output` option and no longer replaces an existing file without `--force`. The
  committed vectors are unchanged.
- The `dev` extra includes `jsonschema` and `cyclonedx-python-lib`, so the CBOM schema test
  runs instead of being skipped.
- README: install from PyPI.

## 0.3.0b1 - 2026-12-22

First public beta. **Not externally audited.** Experimental software for synthetic keys
and synthetic data only.

Earlier versions (up to 0.3.0) were internal prototypes and were never published. This
entry lists the changes relative to them that a caller, operator or integrator will
notice. Detailed migration notes: [SPEC_V2.md](SPEC_V2.md) Section 13.

### Packaging
- Licensed under the Apache License 2.0 (`LICENSE`, `NOTICE`).
- Version `0.3.0b1`; the HTTP health endpoint reports the same version.
- `hypothesis` added to the `dev` extra (the test suite needs it).
- Build backend now requires `setuptools>=77` (SPDX license expression).

### Wire formats
- `PQEV1` and `PQEV2` byte layouts, domain strings, the suite registry and the KDF
  combiner are **unchanged**; envelopes and streams produced by earlier versions still
  open, and the test vectors still verify.
- New ECDSA-P384 signatures (suite `0x0002`; envelopes, streams and policy bundles) are
  emitted low-S. Verification still accepts high-S.

### Security hardening - behavior changes
**Envelope and keys**
- An explicit policy is required by `seal_envelope`, `open_envelope`, `seal_stream` and
  `open_stream`; `policy=None` raises `PolicyViolationError` before any cryptography.
- Only built-in registry suites are accepted (`get_suite`, key constructors, admin keys).
  A key whose suite was replaced or forged can no longer disable the classical signature
  check; it raises `KeyValidationError`. JSON `true` is no longer accepted as suite 1.
- Wrong-typed keys raise `KeyValidationError`; non-string/bytes `context` and non-bytes
  plaintext raise `EnvelopeFormatError` (an integer context used to become NUL bytes).
- `verify_classical_message` rejects a non-empty classical signature on the PQ-only suite
  and an ECDSA signature that is not 96 bytes.
- Keypair `repr()` no longer shows private seeds.
- Key, vault, policy and bundle files over 1 MiB, and JSON with duplicate keys, are
  refused.

**Secret files**
- One atomic writer for key files, vaults and both stream directions: exclusive temp
  file, restrictive ACL applied before the first byte, fsync before rename, and cleanup on
  any exit including `KeyboardInterrupt`/`SystemExit`.
- On Windows the ACL is granted to the process-token account, not to a name taken from
  `USERNAME`; a failed lookup fails closed.
- Decrypted `stream-open` output keeps a user-only DACL on Windows; this costs one
  `icacls` call per stream.
- New `pqenv.find_stale_secret_temp_files(dir)` lists temp files left by a hard kill (it
  never deletes).
- Vault format `pqenv-vault-v2` binds the public keys and suite name; v1 vaults load with
  a warning. Passphrase length is counted in UTF-8 bytes.

**Policy, admission and audit**
- Signed policy bundles are `pqenv-signed-policy-v2`, bound to a route id, verified only
  against the admin key pinned in the store; v1 bundles are rejected.
- Route provisioning requires an admin key different from the sender key, initial epoch
  1, and `policy_id == route_id`; a route id cannot be provisioned twice.
- Policy epochs are bounded (`1..2^63-1`) and one update may raise the epoch by at most
  `2^32` (`EPOCH_JUMP_TOO_LARGE`).
- Kill switch: archive reading of retired suites is opt-in; `required_context` and
  revocation are enforced in archive mode too.
- Admission deduplicates on the full authenticated header hash; caller message ids are
  ignored.
- Rejections before authentication are counted, not written to the audit chain, so
  unauthenticated traffic cannot exhaust a route's audit quota;
  `AdmissionResult.audit_seq` can be `None`. Governance events are always chained.
- Route state is bound into the audit chain: a direct database edit of a route makes
  admission, resume and policy apply fail closed and `verify_chain` report invalid.
  Databases from earlier versions are anchored only from their next governance event.
- Strict input checks: canonical 64-hex key ids, route ids without control, bidi or
  zero-width characters, integer-only timestamps, bounded rollups.
- Nested transactions raise `NestedTransactionError`; a failed COMMIT is rolled back.

**Queue simulator**
- Replay detection runs before decryption, so an already admitted envelope is reported as
  a replay even after a suite retirement or key rotation.
- Broker labels are validated at enqueue; relay recovery keeps capacity headroom and does
  not re-send recently relayed rows to the same broker; outbox rows are confirmed only
  with matching digest and version.
- Bounded retention of unresolved frames, bounded histories, bounded leases and backoff,
  one time source per broker, thread-safe objects (locks), non-WAL databases refused.
- `CONFIRMED` is documented as "the inbox recorded the digest", not an application
  acknowledgement; an admit racing an operator reissue is reported as
  `ADMITTED_UNRESOLVED`.

**Posture scanner and TLS probe**
- Scanning is linear-time on adversarial inputs (previously quadratic cases fixed).
- One malformed file no longer aborts a scan; new findings such as `X509-UNPARSEABLE`,
  `SCAN-FILE-ERROR`, `SCAN-TRUNCATED-KEY-CAP`, `SCAN-NOTHING-INSPECTED`.
- Files are read through a checked file descriptor; junctions are skipped.
- CBOM serial numbers are UUIDv5; the CBOM tool version is the installed package version.
- The TLS probe refuses every non-global address by default, resolves once and connects
  to the pinned address, and applies one overall deadline; bad port or timeout values
  raise `ValueError`.

**HTTP daemon, console and CLI**
- Bearer and admin tokens must be at least 32 visible-ASCII characters with at least 10
  distinct characters, and must differ.
- Admin routes require a separate admin token (503 when none is configured); 10 wrong
  admin tokens in 60 s lock out that client, including the correct token.
- Policy and context for seal/open/admit come from the store; private-key fields in
  requests are refused (403); the key registry API returns public keys only.
- Stricter HTTP: GET/HEAD bodies, duplicate credential headers, malformed typed fields
  and reserved `_http*` route ids give 400; POST to public routes gives 405; header and
  total read deadlines give 408; a busy TLS probe gives 503; error pages are JSON without
  paths; pre-authentication admit rejections return a generic reason.
- Console CSP without `unsafe-inline` (`/console.js`, `/console.css`); `Referrer-Policy`
  and `Cross-Origin-Resource-Policy` headers.
- A non-loopback bind prints a warning; IPv6 binds work; exclusive port bind on Windows.
- `audit/verify` results are cached for up to 5 s.
- CLI: `--policy` required for seal/open commands; passphrases and tokens are refused as
  command-line arguments (use files, environment variables or the prompt);
  `policy-verify` requires `--current-epoch` and `--max-clock-skew`; new `policy-apply`;
  `tls-probe --port`/`--timeout` are range-checked; text output strips control and bidi
  characters.
- Docker image runs as a non-root user with a configurable health-check port.

### Known limitations
- Not externally audited; no independent cryptographic review.
- Tested on one Windows 11 machine only; POSIX file modes, symlink and FIFO handling are
  untested there.
- Formal models are symbolic; several lemmas are still PENDING (see
  `formal/PROOF_REPORT.md`), including chunk-position/truncation binding for `PQEV2`.
- No forward secrecy against later theft of the recipient's static key; no metadata
  privacy; no side-channel or memory-zeroization guarantees.
- `PQEV1` timestamps are caller-asserted; `PQEV2` admission is not implemented.
- The audit chain is not externally anchored.
- The HTTP daemon is plaintext HTTP for loopback use; its key registry is in memory; a
  bearer-token holder can sign as any registered sender.
- Queue behavior is shown only against an in-memory broker.
- ECDSA-P384 verification accepts high-S signatures.
- Full list: [SPEC_V2.md](SPEC_V2.md) Sections 12 and 14.
