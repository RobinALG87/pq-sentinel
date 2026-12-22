# PQ-Sentinel (`pqenv`)

> **BETA - version 0.3.0b4. Not externally audited.**
> PQ-Sentinel is experimental software. No independent cryptographic review has been
> performed, and the formal models are symbolic and partly unfinished. Use it only with
> **synthetic keys and synthetic data**. Do not use it to protect real secrets, production
> keys or live traffic. Report security problems as described in [SECURITY.md](SECURITY.md).
>
> Built with AI-assisted development and review under human direction; not independently
> audited or externally benchmarked.

PQ-Sentinel is a Python workbench for experimenting with post-quantum and hybrid
(post-quantum + classical) protection of asynchronous data. The `pqenv` package provides
a sender-authenticated envelope format for single messages (`PQEV1`) and chunked streams
(`PQEV2`) that composes standardized primitives (ML-KEM, ML-DSA, X25519/X448/P-384,
Ed25519/Ed448/ECDSA, HKDF-SHA3, AES-256-GCM, ChaCha20-Poly1305) through the
`cryptography` library. Around the envelope it adds signed per-route policies with a
suite kill switch, a transactional admission store with a hash-chained audit log, an
adversarial queue simulator, a cryptographic posture scanner that emits a CycloneDX 1.6
CBOM, a TLS probe, a CLI and a loopback HTTP daemon with a web console. It invents no new
cryptographic primitives; the open questions are in the composition, protocol and
operation, which is what this beta is for.

---

## Contents

- [Install](#install)
- [Quick start (CLI)](#quick-start-cli)
- [Library usage](#library-usage)
- [Features](#features)
- [Cryptographic suites](#cryptographic-suites)
- [Security model](#security-model)
- [Known limitations](#known-limitations)
- [Formal models](#formal-models)
- [Tests](#tests)
- [Docker](#docker)
- [Documentation](#documentation)
- [License](#license)

---

## Install

Requirements: Python 3.12 or newer and `cryptography>=48.0.0` (installed automatically).
The test suite passes on Windows 11 (Python 3.12, `cryptography` 48.0.1) and on Linux
(Debian containers, Python 3.12, 3.13 and 3.14, `cryptography` 51.0.1). macOS has not been
tested; see [Known limitations](#known-limitations).

From PyPI (`--pre` because only beta versions exist):

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    POSIX: source .venv/bin/activate
python -m pip install --pre pqenv
```

From a source checkout:

```bash
python -m pip install .
# with test and lint tools (pytest, hypothesis, mypy, ruff):
python -m pip install ".[dev]"
```

The package installs a `pqenv` command. Where console-script launchers are blocked (for
example by an application-control policy), use `python -m pqenv` instead; the two are
equivalent.

---

## Quick start (CLI)

The walkthrough below was run end to end in Git Bash on Windows 11 against an installed
0.3.0b2 wheel, with freshly generated synthetic keys, on 2026-12-22 (every step exited 0;
the round trip in step 3 produced identical plaintext). Run it in an empty scratch
directory.

```bash
mkdir pqenv-demo && cd pqenv-demo

# 1. Generate synthetic keys (default suite 0x0001, hybrid-mlkem768-x25519).
#    keygen writes UNENCRYPTED private keys and warns about it on stderr.
#    Use --suite <name> for another suite; --role defaults to both.
pqenv keygen --name alice --role sign    --out-dir .
pqenv keygen --name bob   --role encrypt --out-dir .

# 2. Create an explicit policy file. seal/open/stream-seal/stream-open require --policy.
python -c "from pqenv import PeerPolicy; PeerPolicy.default(policy_id='demo').save('policy.json')"

# 3. Seal and open a file.
echo "synthetic payload" > plain.txt
pqenv seal --sender-key alice.sign.key.json --recipient-pub bob.enc.pub.json \
  --policy policy.json -i plain.txt -o env.pqe
pqenv open --recipient-key bob.enc.key.json --sender-pub alice.sign.pub.json \
  --policy policy.json -i env.pqe -o dec.txt
cmp plain.txt dec.txt

# 4. Seal a private key into an Argon2id + AES-256-GCM vault.
#    Passphrases are never accepted on the command line: use --passphrase-file,
#    the PQENV_PASSPHRASE environment variable (warns on stderr) or the prompt.
printf 'synthetic-demo-passphrase-42' > pw.txt
pqenv vault-seal -i alice.sign.key.json -o alice.vault.json --passphrase-file pw.txt
pqenv keyinfo alice.vault.json

# 5. Signed policy, route provisioning and admission.
#    The admin key must be a separate signing key (admin != route sender).
pqenv keygen --name admin --role sign --out-dir .
pqenv policy-sign --admin-key admin.sign.key.json --route-id demo --policy policy.json -o bundle.json
pqenv policy-verify bundle.json --admin-pub admin.sign.pub.json \
  --route-id demo --current-epoch 0 --max-clock-skew 300
ALICE_ID=$(pqenv keyinfo alice.sign.pub.json | python -c "import json,sys; print(json.load(sys.stdin)['key_id'])")
BOB_ID=$(pqenv keyinfo bob.enc.pub.json | python -c "import json,sys; print(json.load(sys.stdin)['key_id'])")
pqenv admit-provision --db store.db --route-id demo --admin-pub admin.sign.pub.json \
  --policy policy.json --sender-id "$ALICE_ID" --recipient-id "$BOB_ID"
# Kill switch: an epoch-2 bundle that retires suite 0x0003, applied with the
# admin key pinned in the store (no caller-supplied trust anchor).
pqenv policy-killswitch --admin-key admin.sign.key.json --route-id demo \
  --suite pqonly-mlkem1024-cnsa2 --reason "demo retirement" --policy policy.json -o bundle2.json
pqenv policy-apply --db store.db --route-id demo -i bundle2.json
pqenv admit-deliver --db store.db --route-id demo --recipient-key bob.enc.key.json \
  --sender-pub alice.sign.pub.json -i env.pqe --json      # outcome ACCEPTED
pqenv admit-deliver --db store.db --route-id demo --recipient-key bob.enc.key.json \
  --sender-pub alice.sign.pub.json -i env.pqe --json      # outcome DUPLICATE
pqenv audit-verify --db store.db

# 6. Scan a directory and write a CycloneDX 1.6 CBOM.
pqenv posture-scan --target . --profile cnsa-2.0 --cbom-out cbom.json

# 7. Run the adversarial queue demo (all invariants reported as true).
pqenv queue-demo --json

# 8. Start the HTTP daemon and console on loopback.
#    Tokens: >= 32 visible-ASCII characters, >= 10 distinct, admin token != bearer token.
#    Without an admin token all admin routes are disabled (HTTP 503).
#    Restrict the token files to your own account before real use.
mkdir -p srv
python -c "import secrets; print(secrets.token_urlsafe(32))" > api_token.txt
python -c "import secrets; print(secrets.token_urlsafe(32))" > admin_token.txt
pqenv serve --host 127.0.0.1 --port 8443 --data-dir ./srv \
  --token-file api_token.txt --admin-token-file admin_token.txt
# then open http://127.0.0.1:8443/ (the console) or GET /api/v1/health
```

Step 8 was checked by starting the daemon on a loopback port and requesting
`/api/v1/health` (HTTP 200, reported version `0.3.0b2`). The other HTTP routes are
covered by the test suite, not by this walkthrough. Interactive passphrase and token
prompts were not exercised (no terminal in the test runs).

`serve` speaks **plaintext HTTP**. Keep it on loopback. A non-loopback `--host` is
accepted but prints a warning, because tokens and payloads would then cross the network
unencrypted.

---

## Library usage

This example was run against the installed 0.3.0b2 package:

```python
from pqenv import (
    PeerPolicy,
    generate_encryption_keypair,
    generate_signing_keypair,
    open_envelope,
    seal_envelope,
)

alice = generate_signing_keypair()     # sender, default suite 0x0001
bob = generate_encryption_keypair()    # recipient, same suite
policy = PeerPolicy.default(policy_id="demo")  # an explicit policy is required

envelope = seal_envelope(
    b"synthetic payload", sender=alice, recipient=bob.public, context="demo", policy=policy
)
plaintext, info = open_envelope(
    envelope, recipient=bob, sender=alice.public, expected_context="demo", policy=policy
)
assert plaintext == b"synthetic payload"
```

`policy=None` raises `PolicyViolationError` before any cryptographic operation. Services
should take the policy from the admission store's route record, not from caller input.
More examples are in the test suite under `tests/`.

---

## Features

1. **Hybrid envelope formats `PQEV1` (single message) and `PQEV2` (chunked stream).**
   ML-KEM is combined with a classical key exchange through an HKDF-SHA3 combiner that
   follows NIST SP 800-227 Section 4.6.2; the sender signs with ML-DSA plus a classical
   signature (PQ-only suite `0x0003`: ML-DSA alone). Encrypt-then-sign; both signatures
   are verified before decapsulation; `PQEV2` writes no plaintext to its final path until
   the whole stream has authenticated. Wire layouts: [SPEC.md](SPEC.md) (PQEV1) and
   [SPEC_V2.md](SPEC_V2.md) Section 3 (PQEV2).
2. **Fail-closed API entry checks.** An explicit policy is required; key roles, key suites
   (only the built-in suite registry is accepted), context types and input sizes are
   checked before parsing or cryptography. New ECDSA-P384 signatures are low-S;
   verification still accepts high-S for compatibility.
3. **Seed-only keys and encrypted vaults.** Private keys are stored as FIPS 203/204 seeds.
   Vault format `pqenv-vault-v2` (Argon2id + AES-256-GCM, public keys and suite bound into
   the AAD); legacy `pqenv-vault-v1` files still load with a warning. Secret files are
   written atomically (exclusive temp file, restrictive ACL before the first byte, fsync,
   rename) and temp files are cleaned up on interruption.
4. **Signed route policies and kill switch** (`pqenv-signed-policy-v2`). Bundles are bound
   to a route id, verified against an admin key pinned in the store at provisioning, and
   must strictly increase the epoch (bounded step). A kill switch retires a suite;
   archive reading of retired suites is opt-in.
5. **Transactional admission and audit.** SQLite store with deduplication on the full
   authenticated header hash, SHA3-256 hash-chained audit log with an in-database head
   checkpoint and route-state anchors, and counters (not chain rows) for traffic
   rejected before authentication.
6. **Adversarial queue simulator.** Outbox, inbox and an untrusted in-memory broker with
   digest-based deduplication, digest/version fencing, leases, retries with backoff,
   dead-letter queue and depth quotas.
7. **Posture scanner and CBOM.** Linear-time scanning of configuration files, keys and
   certificates for legacy or weak cryptography, with per-file containment of parse
   errors and per-file work bounds; CycloneDX 1.6 CBOM output.
8. **TLS probe.** Probes only globally routable addresses by default, resolves a name
   once and connects to the pinned address, and applies one overall deadline. It does
   not probe post-quantum key exchange (`pq_kex_probed=False`).
9. **HTTP daemon and console.** Loopback daemon with a server-held, in-memory key
   registry (the API returns public keys only), separate bearer and admin tokens with a
   strength floor and lockout, store-sourced policy, strict HTTP framing and timeouts,
   and a console served with a CSP that has no `unsafe-inline`.

---

## Cryptographic suites

| ID | Name | KEM | Signatures | AEAD | Overhead, 4 KiB payload | Seal p50 | Open p50 |
|---|---|---|---|---|---:|---:|---:|
| `0x0001` | `hybrid-mlkem768-x25519` (default) | ML-KEM-768 + X25519 | ML-DSA-65 + Ed25519 | AES-256-GCM | 4,605 B | 2.45 ms | 1.27 ms |
| `0x0002` | `hybrid-mlkem1024-p384` | ML-KEM-1024 + P-384 | ML-DSA-87 + ECDSA-P384 | AES-256-GCM | 6,500 B | 9.81 ms | 7.12 ms |
| `0x0003` | `pqonly-mlkem1024-cnsa2` | ML-KEM-1024 | ML-DSA-87 | AES-256-GCM | 6,307 B | 2.16 ms | 1.20 ms |
| `0x0004` | `hybrid-mlkem1024-x448-chacha20` | ML-KEM-1024 + X448 | ML-DSA-87 + Ed448 | ChaCha20-Poly1305 | 6,477 B | 5.06 ms | 3.45 ms |

Timings: one run of `pqenv bench --iterations 15 --payload-bytes 4096` on one Windows 11
machine (Python 3.12.10, `cryptography` 48.0.1) on 2026-12-22. They are an observation,
not a benchmark. The byte overheads are deterministic. `bench` covers `PQEV1` only.

`0x0003` has no classical component: its confidentiality and authenticity rest on
ML-KEM-1024 and ML-DSA-87 alone.

---

## Security model

The intended adversaries are: a passive recorder who may later have a cryptographically
relevant quantum computer (harvest now, decrypt later); an active broker or network that
can drop, reorder, replay, modify or relabel messages; and callers or operators who try
to bypass policy (omit it, roll it back, or resurrect retired suites). The goals are
payload confidentiality, sender authenticity with context binding, no live use of
retired suites or revoked keys, and tamper evidence for governance and admission
decisions.

What backs each claim today:

- **Composition argument:** standardized primitives combined as described in the specs;
  no computational security proof of the combiner or the composition exists.
- **Local tests:** unit, adversarial and property-based tests on one Windows 11 machine
  and in Linux containers on that machine.
- **Symbolic models:** Tamarin models of parts of the protocol (next section).
- **Not yet:** any independent review by people outside the project, or any audit.

The web console and the `serve` banner say "NOT EXTERNALLY AUDITED". Scanner and
TLS-probe results carry an `evidence_level` field (E0 or E1): E0 means a design claim
without supporting evidence and E1 means a claim backed by a primary standard and/or
local tests. Higher levels (independent review,
verification tied to the implementation) are not claimed anywhere.

The full threat model, per-claim evidence and the list of non-claims are in
[SPEC.md](SPEC.md) Section 8 and [SPEC_V2.md](SPEC_V2.md) Sections 11, 12 and 14.

---

## Known limitations

- **Not audited, beta quality.** APIs, CLI flags, on-disk formats and wire formats may
  still change before a stable release.
- **No forward secrecy** against later theft of the recipient's long-term key; both
  envelope formats are one-pass, static-recipient constructions.
- **No metadata privacy:** key ids, suite, context and lengths are visible.
- **No side-channel or memory-zeroization guarantees** for the Python code. CPython keeps
  immutable copies of secrets; temp files may survive on SSDs or after a hard kill.
- **`PQEV1` timestamps are not signed;** admission expiry for `PQEV1` is caller-asserted.
  `PQEV2` headers sign their timestamps, but `PQEV2` admission is not implemented (it is
  rejected).
- **Audit log is not externally anchored.** Anyone who can write the SQLite database can
  rewrite chain, head checkpoint and route rows consistently. A real deployment would need
  an external, signed or witnessed anchor.
- **HTTP daemon:** plaintext HTTP, loopback only by design; server-held keys live in
  memory and are lost on restart; any bearer-token holder can make the daemon sign as any
  registered sender key.
- **Queue:** evidence is against an in-memory broker only. `CONFIRMED` means the inbox
  recorded the envelope digest, not that the application processed it. An operator
  reissue racing a consumer admit is detected and reported (`ADMITTED_UNRESOLVED`), not
  prevented.
- **ECDSA-P384 (`0x0002`):** verification accepts high-S signatures for compatibility, so
  older envelopes have a byte-distinct valid twin (admission deduplicates on the header
  hash).
- **Untested here:** real message brokers and process crashes, multi-process
  SQLite contention, the console in a real browser, Argon2id parameter adequacy. Passphrase rules are a heuristic.

Open design questions are listed in [SPEC_V2.md](SPEC_V2.md) Section 14.

---

## Formal models

[`formal/`](formal/) contains symbolic Tamarin (Dolev-Yao) models. **Results are stated
only in [`formal/PROOF_REPORT.md`](formal/PROOF_REPORT.md)**; read it for lemma-level
results, tool version and the exact files the results belong to. In short, as of that
report:

- `pqenv_v2_hardened.spthy` (the `PQEV2` stream as implemented, hybrid suites): 19 of 21
  lemmas verified; **`L2b_anti_surreptitious_forwarding` and `L3_chunk_position_binding`
  are PENDING** (the runs did not finish).
- `pqenv_v2_suite_class.spthy` (hybrid vs PQ-only suite, hybrid stripping): 12 of 12
  lemmas verified.
- `signed_policy_v2.spthy` (signed policy v2 and store apply): 11 of 11 lemmas
  verified (including `L1a_pinned_admin_identity` via an inductive helper lemma);
  global epoch monotonicity is not proved.
- `queue_outbox_v1.spthy` (outbox, inbox, consumer): 21 of 21 lemmas verified
  (all 5 safety lemmas and all 16 reachability lemmas, including
  `Q0f_superseded_payload_admitted_reachable`).
- Negative controls `nc1`-`nc11` and `nc15` each remove one guard. `nc5`-`nc8`, `nc10`
  and `nc11` produced the expected attack traces; `nc9` is a redundancy probe (expected
  to verify, and did); **`nc15` is PENDING**, so the final-chunk / truncation binding has
  no machine-checked result yet.
- `pqenv_v1.spthy`, `pqenv_v2.spthy` (a pre-hardening model that does not match the
  implemented stream) and `nc1`-`nc4` were not re-run for this report.
  `queue_outbox_v1_digest_reuse.spthy` is stale and was not run.

Limits that apply whatever the results: the KEM is modelled as ideal and perfectly
binding; streams have one or two chunks; clocks, archive mode and parser bounds are not
modelled; `PQEV1` admission and the SQLite store, audit chain, vault, HTTP daemon and
scanner have no model. A symbolic result is not a computational proof and says nothing
about side channels or implementation bugs. The raw Tamarin run logs (with local
container/path headers scrubbed; see `formal/PROOF_REPORT.md` §6) are included
under `formal/logs/`.

---

## Tests

```bash
python -m pip install ".[dev]"
python -m pytest -q --basetemp=.pytest_tmp
python -m mypy --strict pqenv tests vectors
python -m ruff check pqenv tests vectors
```

On 2026-12-22 the suite reported **821 passed, 4 skipped** both on Windows 11 and on Linux
(Python 3.12, 3.13 and 3.14); `mypy --strict` and `ruff` reported no issues. The skips are
platform-specific tests: Windows ACLs and exclusive port binding are covered only on
Windows, POSIX file modes, FIFOs and symlinks only on Linux. `--basetemp` keeps the ACL
test out of `%TEMP%`, where it can fail on Windows because of inherited permissions.
[CI](.github/workflows/ci.yml) runs the same checks on every push and pull request. Test vectors for both wire formats are in
[`vectors/`](vectors/).

---

## Docker

```bash
docker build -t pq-sentinel:beta .
docker run --rm pq-sentinel:beta queue-demo --json
```

The image runs as a non-root user and its `HEALTHCHECK` port follows
`PQSENTINEL_HEALTH_PORT` (default 8443). The image build and `queue-demo` inside it were
run locally during development; running `serve` in a container has not been tested.

Running `serve` in a container is **not a supported configuration** in this beta: the
daemon speaks plaintext HTTP and is designed for a loopback bind, and a published
container port only reaches a non-loopback bind inside the container (which the CLI
warns about). If you experiment anyway, publish the port on the **host loopback only**
(`-p 127.0.0.1:8443:8443`) and pass the tokens with `--token-file` /
`--admin-token-file` from a read-only mounted file; without a token file the daemon
prints a generated bearer token to stdout, that is, into `docker logs`.

---

## Documentation

- [SPEC.md](SPEC.md) - `PQEV1` envelope: wire format, key ids, combiner, policy semantics,
  security claims and non-claims.
- [SPEC_V2.md](SPEC_V2.md) - full architecture: `PQEV2` streams, vault, signed policy,
  admission and audit, queue, HTTP daemon, scanner, CLI, limitations, open questions.
- [formal/PROOF_REPORT.md](formal/PROOF_REPORT.md) - formal model results.
- [CHANGELOG.md](CHANGELOG.md) - changes in this release.
- [SECURITY.md](SECURITY.md) - how to report vulnerabilities, supported versions, scope.

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See also [NOTICE](NOTICE).
