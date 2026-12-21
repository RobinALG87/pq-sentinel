"""Typed error hierarchy for pqenv / PQ-Sentinel."""

from __future__ import annotations


class PQEnvError(Exception):
    """Base error for all pqenv failures."""


class EnvelopeFormatError(PQEnvError):
    """Malformed, truncated, oversized, or non-canonical envelope bytes."""


class KeyValidationError(PQEnvError):
    """Invalid key material, seed length, role mismatch, or suite mismatch."""


class KeystoreError(PQEnvError):
    """Encrypted keystore decryption failure, wrong passphrase, or corrupt vault."""


class PolicyViolationError(PQEnvError):
    """Suite retired/disallowed, key revoked, rollback detected, or context mismatch."""


class AuthenticationError(PQEnvError):
    """Signature verification failed (ML-DSA, classical component, or policy signature)."""


class DecryptionError(PQEnvError):
    """AEAD authentication/decryption failed (incl. KEM implicit rejection or tampering)."""


class AdmissionError(PQEnvError):
    """Stateful admission rejection (replay, conflict, expired, or suspended store)."""


class AuditIntegrityError(PQEnvError):
    """Hash-chained audit ledger verification failed (tampering or gap detected)."""
