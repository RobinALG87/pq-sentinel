# Security Policy

## Status

PQ-Sentinel (`pqenv`) is **beta** software (0.3.0b4). It has **not been externally
audited**, and no independent cryptographic review has taken place. It is experimental
and intended for synthetic keys and synthetic data only. Do not use it to protect real
secrets, production keys or live traffic.

The known limitations and non-claims are listed in [README.md](README.md) ("Known
limitations"), [SPEC.md](SPEC.md) Section 8 and [SPEC_V2.md](SPEC_V2.md) Sections 12 and
14. Reports about those documented limitations are still welcome if you can show a
concrete impact beyond what is documented.

## Supported versions

| Version | Supported |
|---|---|
| 0.3.0b4 | Yes (current beta) |
| 0.3.0b3 | No (upgrade to 0.3.0b4) |
| 0.3.0b2 | No (upgrade to 0.3.0b4) |
| 0.3.0b1 | No (upgrade to 0.3.0b4) |
| Earlier versions | No (never published) |

Security fixes are made on the latest beta only.

## Reporting a vulnerability

Please report vulnerabilities privately using the repository's **private security
advisory** feature ("Report a vulnerability" on the repository's Security tab). Do not
open a public issue for a suspected vulnerability.

Helpful information:

- affected version and component (for example `PQEV1` envelope, `PQEV2` stream, vault,
  signed policy, admission/audit, queue, HTTP daemon, scanner, TLS probe, CLI);
- a description of the issue and its impact;
- steps to reproduce, ideally with synthetic keys and a minimal script or test;
- whether you believe the issue is in this code, in a formal model under `formal/`, or in
  a dependency.

Never include real private keys, passphrases, tokens or production data in a report.

This is a small, volunteer-run beta project. Reports are read and acknowledged on a best
effort basis; there is no guaranteed response time and no bug bounty.

## Scope

In scope:

- the `pqenv` Python package in this repository (envelope and stream formats, key and
  vault handling, signed policy, admission store and audit chain, queue simulator,
  posture scanner, TLS probe, HTTP daemon and console, CLI);
- the specifications ([SPEC.md](SPEC.md), [SPEC_V2.md](SPEC_V2.md)) where the design
  itself is flawed;
- the Tamarin models in `formal/` where a model misstates the protocol or a stated result
  is wrong;
- the `Dockerfile` in this repository.

Out of scope:

- use with real or production keys, real traffic or production deployments - the
  software is experimental and makes no claim to protect them;
- the HTTP daemon exposed beyond loopback, or without TLS in front of it (plaintext HTTP
  by design; documented);
- limitations already documented as non-claims: no forward secrecy against later theft of
  a recipient's static key, no metadata privacy, no side-channel resistance or memory
  zeroization in Python code, caller-asserted `PQEV1` timestamps, the audit chain not
  being externally anchored, the in-memory key registry and broker, and acceptance of
  high-S ECDSA-P384 signatures - unless you show an impact beyond what is documented;
- vulnerabilities in dependencies (`cryptography`, OpenSSL, Python) that are not caused by
  how this project uses them - please report those upstream;
- denial of service that requires local administrator access or control of the host.
