# Contributing to PQ-Sentinel (`pqenv`)

Thanks for looking at PQ-Sentinel. The most useful contributions right now are
**independent technical review, counterexamples, failing tests and documentation
corrections** — especially in cryptography composition, policy/admission state
machines, parsing edge cases and Tamarin modelling.

> **Security vulnerabilities:** Do **not** open a public issue. Use GitHub's
> Private Vulnerability Reporting on the Security tab as described in
> [SECURITY.md](SECURITY.md).

## Scope

- All keys, payloads and fixtures must be **synthetic** — never commit real keys,
  credentials, personal paths or production traffic captures.
- This project composes standardized primitives through `cryptography`. Pull
  requests adding custom cryptographic mathematics or silent algorithm fallbacks
  will be declined.
- Any change to wire formats (`PQEV1`/`PQEV2`) or domain-separation strings must
  include updated specification text and matching test vectors (never silently
  alter frozen `vectors/test_vectors_v1.json` plaintext or outputs).

## Local Setup & Checks

Requires Python 3.12+.

```bash
python -m pip install -e ".[dev]"
python -m pytest -q -rs
python -m mypy --strict pqenv tests vectors
python -m ruff check pqenv tests vectors
```

On Windows, if `%TEMP%` triggers cleanup permissions errors during pytest, pass
`--basetemp=.pytest_tmp` and remove `.pytest_tmp` afterwards.

## Reporting a Design or Formal-Proof Flaw

For non-exploitable design questions, specification ambiguities or Tamarin
modelling/non-termination issues, open an issue using the **Design or proof flaw**
template. Minimal reproducing examples (a small Python test or reduced `.spthy`
file) are especially helpful.

## Formal Models (`formal/`)

Tamarin `.spthy` models must remain pure 7-bit ASCII. Any non-comment change to a
`.spthy` file invalidates its prior recorded result in `formal/PROOF_REPORT.md`
until re-run and updated with verbatim output.

## Licensing

By submitting a pull request, you agree that your contribution will be licensed
under the project's [Apache-2.0](LICENSE) license.
