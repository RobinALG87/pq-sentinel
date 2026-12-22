"""Active TLS Endpoint Auditor for PQ-readiness, fallback detection, and honest capability reporting.

Prototype (beta); aligns with NSA PP-26-4956.

Hardening summary:
  - Keyword-only allow_private=False target policy rejecting loopback/private/link-local
    before connecting; structured TlsProbeResult for expected OSError/ssl.SSLError/
    ValueError/UnsupportedAlgorithm with epistemic_note intact; ambiguous TLS 1.2
    fallback reported as None, not false safety.
  - Resolve once and pin the resolved IP for every stage while sending the hostname as
    SNI (DNS rebinding); one overall deadline across resolution/connect/handshake/retry/
    fallback with resolution bounded by a helper thread; deny-by-default target policy
    using is_global with IPv4-mapped, CGNAT, multicast and site-local coverage; no
    leaf-certificate parse exception escapes; port/timeout validation; OpenSSL-metadata
    CBC/static-RSA classification of the negotiated suite; honest epistemic note and
    fallback wording.
WARNING: Client-side probe only observes a single hop (RFC 9846 §9.3) and respects stdlib OpenSSL limits.
"""

from __future__ import annotations

import ipaddress
import json
import math
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

# `dsa` was deprecated in cryptography 51.0.0; import tolerantly so future removals
# do not break module loading.
try:
    from cryptography.hazmat.primitives.asymmetric import dsa as _dsa

    _DSA_PUBLIC_KEY_TYPES: tuple[type[Any], ...] = (_dsa.DSAPublicKey,)
except ImportError:
    _DSA_PUBLIC_KEY_TYPES = ()

from .posture import SEVERITY_ORDER, _cipher_name_is_cbc_or_static_rsa, _openssl_cipher_meta, validate_profile


@dataclass(frozen=True, slots=True)
class TlsCertificateInfo:
    """Parsed X.509 leaf certificate metadata from a TLS handshake."""

    subject: str
    issuer: str
    not_before: str
    not_after: str
    is_expired: bool
    is_not_yet_valid: bool
    public_key_type: str
    public_key_bits: int | None
    public_key_curve: str | None
    signature_algorithm_oid: str
    signature_algorithm_name: str
    signature_hash: str | None
    san_dns_names: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "is_expired": self.is_expired,
            "is_not_yet_valid": self.is_not_yet_valid,
            "public_key_type": self.public_key_type,
            "public_key_bits": self.public_key_bits,
            "public_key_curve": self.public_key_curve,
            "signature_algorithm_oid": self.signature_algorithm_oid,
            "signature_algorithm_name": self.signature_algorithm_name,
            "signature_hash": self.signature_hash,
            "san_dns_names": list(self.san_dns_names),
        }


@dataclass(frozen=True, slots=True)
class TlsProbeFinding:
    """One finding emitted by the active TLS endpoint auditor."""

    finding_id: str
    severity: str
    title: str
    detail: str
    recommendation: str
    evidence_level: str = "E1"

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "evidence_level": self.evidence_level,
        }


@dataclass(slots=True)
class TlsProbeResult:
    """Structured result of probing a TLS endpoint."""

    host: str
    port: int
    profile: str
    probed_at: str
    cert_verified: bool
    verification_error: str | None
    negotiated_version: str | None
    cipher_name: str | None
    cipher_protocol: str | None
    cipher_bits: int | None
    tls12_fallback_accepted: bool | None
    leaf_cert: TlsCertificateInfo | None
    openssl_version: str
    pq_kex_probed: bool
    pq_kex_status: str
    epistemic_note: str
    findings: list[TlsProbeFinding]
    probe_error: str | None = None

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {s: 0 for s in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "profile": self.profile,
            "probed_at": self.probed_at,
            "cert_verified": self.cert_verified,
            "verification_error": self.verification_error,
            "negotiated_version": self.negotiated_version,
            "cipher_name": self.cipher_name,
            "cipher_protocol": self.cipher_protocol,
            "cipher_bits": self.cipher_bits,
            "tls12_fallback_accepted": self.tls12_fallback_accepted,
            "leaf_cert": self.leaf_cert.to_dict() if self.leaf_cert is not None else None,
            "openssl_version": self.openssl_version,
            "pq_kex_probed": self.pq_kex_probed,
            "pq_kex_status": self.pq_kex_status,
            "epistemic_note": self.epistemic_note,
            "probe_error": self.probe_error,
            "severity_counts": self.severity_counts,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"


def _parse_leaf_certificate(der_bytes: bytes) -> TlsCertificateInfo:
    cert = x509.load_der_x509_certificate(der_bytes)
    now = datetime.now(UTC)

    pub_type = "Unknown"
    pub_bits: int | None = None
    pub_curve: str | None = None
    try:
        pub = cert.public_key()
    except UnsupportedAlgorithm:
        # Honest degradation: keep the certificate metadata, report key type Unknown.
        pub = None
    if isinstance(pub, rsa.RSAPublicKey):
        pub_type = "RSA"
        pub_bits = pub.key_size
    elif _DSA_PUBLIC_KEY_TYPES and isinstance(pub, _DSA_PUBLIC_KEY_TYPES):
        pub_type = "DSA"
        pub_bits = pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        pub_type = "EC"
        pub_bits = pub.curve.key_size
        pub_curve = pub.curve.name
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        pub_type = "Ed25519"
        pub_bits = 256
    elif isinstance(pub, ed448.Ed448PublicKey):
        pub_type = "Ed448"
        pub_bits = 448

    try:
        sig_hash_obj = cert.signature_hash_algorithm
        sig_hash = sig_hash_obj.name.upper() if sig_hash_obj is not None else None
    except Exception:
        sig_hash = None

    san_names: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_names = list(san_ext.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass

    return TlsCertificateInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc.isoformat(),
        not_after=cert.not_valid_after_utc.isoformat(),
        is_expired=cert.not_valid_after_utc < now,
        is_not_yet_valid=cert.not_valid_before_utc > now,
        public_key_type=pub_type,
        public_key_bits=pub_bits,
        public_key_curve=pub_curve,
        signature_algorithm_oid=cert.signature_algorithm_oid.dotted_string,
        signature_algorithm_name=cert.signature_algorithm_oid._name,
        signature_hash=sig_hash,
        san_dns_names=tuple(san_names),
    )


def _stage_remaining(stage_deadline: float) -> float:
    """Seconds left before a stage deadline; TimeoutError once it has passed."""
    remaining = stage_deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("TLS probe stage deadline exceeded")
    return remaining


def _connect_and_inspect(
    host: str,
    port: int,
    *,
    server_hostname: str,
    timeout: float,
    context: ssl.SSLContext,
) -> tuple[str | None, tuple[str, str, int] | None, bytes | None]:
    """Connect to `host` (a pinned IP literal from probe_tls_endpoint) and handshake.

    `timeout` is this stage's total budget: the TCP connect gets it, and the TLS
    handshake gets only what is left (CPython applies a socket timeout to the
    whole handshake as one deadline), so connect + handshake cannot take 2x.
    """
    stage_deadline = time.monotonic() + timeout
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        raw_sock.settimeout(_stage_remaining(stage_deadline))
        with context.wrap_socket(raw_sock, server_hostname=server_hostname) as ssock:
            version = ssock.version()
            cipher = ssock.cipher()
            der_cert = ssock.getpeercert(binary_form=True)
            return version, cipher, der_cert


_PROTOCOL_REFUSAL_REASONS: frozenset[str] = frozenset(
    {
        "TLSV1_ALERT_PROTOCOL_VERSION",
        "SSLV3_ALERT_PROTOCOL_VERSION",
        "UNSUPPORTED_PROTOCOL",
        "NO_PROTOCOLS_AVAILABLE",
        "VERSION_TOO_LOW",
        "VERSION_TOO_HIGH",
    }
)


def _check_tls12_fallback(
    host: str,
    port: int,
    *,
    server_hostname: str,
    timeout: float,
) -> bool | None:
    """Active TLS 1.2 downgrade probe; never raises.

    Returns True (fallback accepted), False (clearly refused with a
    protocol-version alert), or None (ambiguous/unknown — an
    ambiguous ssl.SSLError such as a cipher mismatch must not be reported as
    false safety). OSError/timeout also maps to None.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        stage_deadline = time.monotonic() + timeout
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(_stage_remaining(stage_deadline))
            with ctx.wrap_socket(raw_sock, server_hostname=server_hostname):
                return True
    except ssl.SSLError as exc:
        reason = str(getattr(exc, "reason", "") or "").upper()
        if reason in _PROTOCOL_REFUSAL_REASONS:
            return False
        return None
    except OSError:
        return None
    except ValueError:
        return None


# --- Target policy and structured error results ------------------------------

_REJECTED_TARGET_CATEGORIES: frozenset[str] = frozenset(
    {
        "loopback",
        "private",
        "link_local",
        "unspecified",
        "reserved",
        "multicast",
        "site_local",
        "non_global",
        "unparseable",
    }
)

# At most this many distinct resolved addresses are tried for the first connect.
_MAX_CONNECT_ADDRESSES = 4

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _classify_ip(addr: IpAddress) -> str:
    """Deny-by-default address classification.

    Only addresses Python's ipaddress marks globally reachable (is_global, per
    the IANA special-purpose registries) and that are not multicast count as
    'public'. This adds CGNAT 100.64/10, multicast, deprecated IPv6 site-local
    fec0::/10, benchmarking, documentation and the remaining special-purpose
    ranges to the previous loopback/private/link-local/unspecified/reserved
    list. IPv4-mapped IPv6 (::ffff:a.b.c.d) is classified by its IPv4 address.
    """
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return _classify_ip(addr.ipv4_mapped)
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_multicast:
        return "multicast"
    if addr.is_unspecified:
        return "unspecified"
    if isinstance(addr, ipaddress.IPv6Address) and addr.is_site_local:
        return "site_local"
    if addr.is_private:
        return "private"
    if addr.is_reserved:
        return "reserved"
    if not addr.is_global:
        return "non_global"
    return "public"


def _getaddrinfo_bounded(host: str, port: int, timeout: float) -> list[Any]:
    """socket.getaddrinfo bounded by `timeout`.

    The stdlib resolver has no timeout parameter, so the lookup runs in a daemon
    helper thread and the caller waits at most `timeout`. Honest limit: on
    timeout the caller returns, but the helper thread (and the OS resolver
    query it is blocked in) may keep running until the system resolver gives
    up; it is a daemon thread and never blocks interpreter exit.
    """
    box: dict[str, Any] = {}
    done = threading.Event()

    def _run() -> None:
        try:
            box["result"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except BaseException as exc:  # handed to the caller below, never lost
            box["error"] = exc
        finally:
            done.set()

    worker = threading.Thread(target=_run, name="pqenv-tls-probe-resolve", daemon=True)
    worker.start()
    if not done.wait(max(0.0, timeout)):
        raise TimeoutError(f"name resolution exceeded the probe deadline ({timeout:.2f}s left)")
    if "error" in box:
        err = box["error"]
        if isinstance(err, OSError):
            raise err
        raise OSError(f"name resolution failed: {type(err).__name__}")
    result: list[Any] = box["result"]
    return result


def _resolve_target_addresses(
    host: str, port: int, *, deadline: float | None = None
) -> list[IpAddress | None]:
    """Resolve a target host ONCE (literals parsed directly, names via getaddrinfo).

    Raises OSError (incl. socket.gaierror and TimeoutError) on resolution
    failure; callers map that to a structured result. The returned addresses
    are both classified by the target policy AND used for every connection
    (no second resolution, so DNS rebinding cannot swap the address
    between the policy check and the connect). An entry that is not a parseable
    IP address is returned as None so the policy fails closed on it.
    """
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        pass
    timeout = 3600.0 if deadline is None else deadline - time.monotonic()
    if timeout <= 0:
        raise TimeoutError("name resolution skipped: probe deadline already exhausted")
    addresses: list[IpAddress | None] = []
    for info in _getaddrinfo_bounded(host, port, timeout):
        try:
            sockaddr = info[4]
            addr_text = str(sockaddr[0])
            if len(sockaddr) >= 4 and sockaddr[3] and "%" not in addr_text:
                addr_text = f"{addr_text}%{sockaddr[3]}"  # keep the IPv6 zone id
            addresses.append(ipaddress.ip_address(addr_text))
        except (ValueError, TypeError, IndexError):
            addresses.append(None)
    return addresses


def _validate_probe_arguments(port: Any, timeout: Any) -> None:
    """Caller-argument validation: ValueError like an invalid profile."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"port must be an integer in 1..65535, got {port!r}")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError(f"timeout must be a finite number of seconds > 0, got {timeout!r}")


def _build_epistemic_note() -> str:
    return (
        f"Local runtime uses {ssl.OPENSSL_VERSION}. Python stdlib `ssl` does not expose "
        "TLS 1.3 ServerHello `key_share` negotiated groups, and OpenSSL < 3.5 lacks native "
        "X25519MLKEM768 wire probing; therefore `pq_kex_probed=False` and wire PQ KEM "
        "negotiation is reported honestly as UNVERIFIED. Observation covers only the first "
        "TCP/TLS hop and does not inspect 0-RTT or psk_ke resumption policies. The probe "
        "client enforces the stdlib minimum of TLS 1.2, so an endpoint that only speaks "
        "TLS 1.0/1.1 surfaces as a probe error rather than as a negotiated deprecated version "
        "(legacy versions are not actively probed), and it offers only the key-exchange groups "
        "the local OpenSSL build enables by default. All stages (name resolution, connect, "
        "handshake, unverified retry, TLS 1.2 fallback probe) share one overall deadline equal "
        "to `timeout` and connect to the single address resolved once at the start; name "
        "resolution is bounded by waiting on a helper thread, which may outlive the deadline "
        "if the system resolver blocks."
    )


def _hndl_note_finding() -> TlsProbeFinding:
    return TlsProbeFinding(
        finding_id="TLS-HNDL-SINGLE-HOP-AND-0RTT-NOTE",
        severity="LOW",
        title="Single-hop probe; PQ key_share, 0-RTT HNDL, and upstream hops unverified",
        detail=(
            "Client-side stdlib TLS probe cannot inspect ServerHello key_share (e.g. X25519MLKEM768), "
            "cannot verify whether 0-RTT early data or psk_ke resumption are enabled, and does "
            "not observe proxy->origin backend hops (RFC 9846 §9.3)."
        ),
        recommendation=(
            "Audit TLS terminator config (posture.py) and upstream hops, disable 0-RTT for "
            "sensitive requests, and use pqenv end-to-end envelopes across untrusted intermediaries."
        ),
        evidence_level="E0",
    )


def _probe_error_result(
    *,
    host: str,
    port: int,
    profile: str,
    epistemic_note: str,
    probe_error: str,
    error_finding_id: str = "TLS-PROBE-ERROR",
    error_title: str = "TLS probe could not complete",
    error_detail: str | None = None,
    severity: str = "MEDIUM",
    cert_verified: bool = False,
    verification_error: str | None = None,
) -> TlsProbeResult:
    """Structured result for expected failure modes; epistemic_note stays intact."""
    findings = [
        TlsProbeFinding(
            finding_id=error_finding_id,
            severity=severity,
            title=error_title,
            detail=error_detail or probe_error,
            recommendation=(
                "Treat the probe outcome as unknown; verify target reachability, certificate "
                "chain and target policy manually before drawing conclusions."
            ),
        ),
        _hndl_note_finding(),
    ]
    return TlsProbeResult(
        host=host,
        port=port,
        profile=profile,
        probed_at=datetime.now(UTC).isoformat(),
        cert_verified=cert_verified,
        verification_error=verification_error,
        negotiated_version=None,
        cipher_name=None,
        cipher_protocol=None,
        cipher_bits=None,
        tls12_fallback_accepted=None,
        leaf_cert=None,
        openssl_version=ssl.OPENSSL_VERSION,
        pq_kex_probed=False,
        pq_kex_status="UNVERIFIED (stdlib ssl cannot inspect TLS 1.3 ServerHello key_share group)",
        epistemic_note=epistemic_note,
        findings=findings,
        probe_error=probe_error,
    )


_WEAK_NEGOTIATED_TOKENS: tuple[str, ...] = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5")


def _classify_negotiated_cipher(cipher_name: str) -> str | None:
    """Classify a negotiated suite name: 'weak', 'cbc-or-static-rsa' or None.

    ssl.SSLSocket.cipher() returns OpenSSL names, which carry no 'CBC'
    marker (e.g. ECDHE-ECDSA-AES128-SHA256 is CBC; AES128-GCM-SHA256 uses
    static-RSA key exchange). The local OpenSSL cipher table (shared with the
    posture scanner) supplies symmetric-mode / key-exchange metadata; IANA-style
    names keep the substring rules.
    """
    upper = cipher_name.upper()
    if any(tok in upper for tok in _WEAK_NEGOTIATED_TOKENS):
        return "weak"
    meta = _openssl_cipher_meta().get(upper)
    if meta is not None and meta[0] in {"rc4", "des-cbc", "des-ede3-cbc"}:
        return "weak"
    if _cipher_name_is_cbc_or_static_rsa(cipher_name) or upper.startswith("TLS_RSA_"):
        return "cbc-or-static-rsa"
    return None


def _evaluate_probe_findings(
    *,
    profile: str,
    cert_verified: bool,
    verification_error: str | None,
    negotiated_version: str | None,
    cipher_name: str | None,
    tls12_fallback_accepted: bool | None,
    leaf_cert: TlsCertificateInfo | None,
) -> list[TlsProbeFinding]:
    findings: list[TlsProbeFinding] = []

    if not cert_verified:
        findings.append(
            TlsProbeFinding(
                finding_id="TLS-CERT-UNVERIFIED",
                severity="HIGH",
                title="TLS certificate chain failed trust verification",
                detail=f"System/configured CA verification failed: {verification_error or 'unknown error'}.",
                recommendation="Provision a trusted certificate chain and verify hostname SAN alignment.",
            )
        )

    if negotiated_version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
        findings.append(
            TlsProbeFinding(
                finding_id="TLS-DEPRECATED-VERSION",
                severity="CRITICAL",
                title=f"Deprecated protocol negotiated: {negotiated_version}",
                detail=f"Endpoint negotiated {negotiated_version}, which is obsolete and insecure.",
                recommendation="Disable SSLv3/TLS 1.0/TLS 1.1 and enforce TLS 1.3.",
            )
        )
    elif negotiated_version == "TLSv1.2":
        findings.append(
            TlsProbeFinding(
                finding_id="TLS-12-ONLY-NEGOTIATED",
                severity="HIGH",
                title="Endpoint negotiated classical-only TLS 1.2",
                detail="TLS 1.2 has no standardized PQ hybrid key exchange (X25519MLKEM768).",
                recommendation="Upgrade endpoint to TLS 1.3 with hybrid PQ key exchange.",
            )
        )

    if tls12_fallback_accepted is True:
        findings.append(
            TlsProbeFinding(
                finding_id="TLS-12-FALLBACK-ACCEPTED",
                severity="HIGH",
                title="Endpoint accepts TLS 1.2 fallback handshakes",
                detail=(
                    "A TLS 1.2-only handshake succeeded, so TLS 1.2-only clients (and any client an "
                    "active attacker can restrict to TLS 1.2 without the RFC 8446 §4.1.3 downgrade "
                    "check) get classical-only key exchange. TLS 1.3-capable peers that enforce the "
                    "RFC 8446 downgrade sentinel are not silently downgraded."
                ),
                recommendation="Disable TLS 1.2 on PQ-sensitive endpoints or enforce strict TLS 1.3.",
            )
        )

    if cipher_name:
        cipher_class = _classify_negotiated_cipher(cipher_name)
        if cipher_class == "weak":
            findings.append(
                TlsProbeFinding(
                    finding_id="TLS-WEAK-CIPHER",
                    severity="CRITICAL",
                    title=f"Weak cipher suite negotiated: {cipher_name}",
                    detail="Negotiated cipher uses broken symmetric/hash primitives.",
                    recommendation="Enforce TLS 1.3 AEAD suites (AES-256-GCM / ChaCha20-Poly1305).",
                )
            )
        elif cipher_class == "cbc-or-static-rsa":
            findings.append(
                TlsProbeFinding(
                    finding_id="TLS-CBC-OR-STATIC-RSA",
                    severity="HIGH",
                    title=f"Legacy CBC or static-RSA cipher negotiated: {cipher_name}",
                    detail="Cipher lacks modern AEAD or ephemeral forward secrecy.",
                    recommendation="Configure TLS 1.3 AEAD cipher suites only.",
                )
            )

    if leaf_cert is not None:
        if leaf_cert.is_expired:
            findings.append(
                TlsProbeFinding(
                    finding_id="TLS-CERT-EXPIRED",
                    severity="CRITICAL",
                    title="Leaf X.509 certificate is expired",
                    detail=f"Certificate expired at {leaf_cert.not_after}.",
                    recommendation="Renew server certificate immediately.",
                )
            )
        elif leaf_cert.is_not_yet_valid:
            findings.append(
                TlsProbeFinding(
                    finding_id="TLS-CERT-NOT-YET-VALID",
                    severity="MEDIUM",
                    title="Leaf X.509 certificate is not yet valid",
                    detail=f"Certificate notBefore is {leaf_cert.not_before}.",
                    recommendation="Check server clock and certificate validity window.",
                )
            )

        if leaf_cert.signature_hash in {"MD5", "SHA1"}:
            findings.append(
                TlsProbeFinding(
                    finding_id="TLS-CERT-WEAK-SIG-HASH",
                    severity="CRITICAL",
                    title=f"Leaf certificate signed with weak hash {leaf_cert.signature_hash}",
                    detail=f"Signature algorithm {leaf_cert.signature_algorithm_name} uses {leaf_cert.signature_hash}.",
                    recommendation="Re-issue certificate with SHA-384/SHA-256 or ML-DSA.",
                )
            )

        pk_type = leaf_cert.public_key_type
        bits = leaf_cert.public_key_bits or 0
        curve = leaf_cert.public_key_curve or ""
        if pk_type == "RSA":
            if bits < 2048:
                findings.append(
                    TlsProbeFinding(
                        finding_id="TLS-CERT-RSA-LT2048",
                        severity="CRITICAL",
                        title=f"Leaf certificate uses weak RSA-{bits}",
                        detail="RSA key size is below 2048-bit minimum.",
                        recommendation="Replace with P-384+ interim or PQ/hybrid certificate.",
                    )
                )
            elif bits < 3072:
                findings.append(
                    TlsProbeFinding(
                        finding_id="TLS-CERT-RSA-LT3072",
                        severity="HIGH",
                        title=f"Leaf certificate uses RSA-{bits} (< 3072 bits)",
                        detail=(
                            f"RSA-{bits} fails NSA PP-26-4956 / CNSA 2.0 3072-bit interim floor "
                            "(RSA-2048 marked last-resort only)."
                        ),
                        recommendation="Upgrade leaf certificate to P-384 / RSA >= 3072 interim or ML-DSA.",
                    )
                )
            else:
                findings.append(
                    TlsProbeFinding(
                        finding_id="TLS-CERT-RSA-INTERIM",
                        severity="HIGH" if profile == "cnsa-2.0" else "INFO",
                        title=f"Leaf certificate uses classical RSA-{bits}",
                        detail="Classical authentication (verify-now semantics; acceptable interim under PP-26-4956).",
                        recommendation="Plan migration to ML-DSA / hybrid authentication when PKI supports it.",
                    )
                )
        elif pk_type == "DSA":
            findings.append(
                TlsProbeFinding(
                    finding_id="TLS-CERT-DSA",
                    severity="CRITICAL",
                    title="Leaf certificate uses disallowed DSA key",
                    detail="DSA is non-approved under NSA PP-26-4956.",
                    recommendation="Replace immediately with P-384 or ML-DSA certificate.",
                )
            )
        elif pk_type == "EC":
            if bits < 384:
                sev = "HIGH" if profile in {"nsa-pp-26-4956", "cnsa-2.0"} else "MEDIUM"
                findings.append(
                    TlsProbeFinding(
                        finding_id="TLS-CERT-ECC-LT384",
                        severity=sev,
                        title=f"Leaf certificate uses <384-bit ECC ({curve})",
                        detail=(
                            f"NSA PP-26-4956 excludes ECC other than P-384/P-521; leaf uses {curve}."
                        ),
                        recommendation="Re-issue leaf certificate with ECDSA P-384/P-521 or ML-DSA.",
                    )
                )
            else:
                findings.append(
                    TlsProbeFinding(
                        finding_id="TLS-CERT-ECC-P384-INTERIM",
                        severity="INFO",
                        title=f"Leaf certificate uses interim classical {curve}",
                        detail=f"{curve} meets NSA PP-26-4956 interim classical ECC floor (auth only; not PQ).",
                        recommendation="Track PKI migration to ML-DSA certificates.",
                    )
                )
        elif pk_type in {"Ed25519", "Ed448"}:
            sev = "HIGH" if profile in {"nsa-pp-26-4956", "cnsa-2.0"} else "MEDIUM"
            findings.append(
                TlsProbeFinding(
                    finding_id="TLS-CERT-EDDSA",
                    severity=sev,
                    title=f"Leaf certificate uses {pk_type} (EdDSA)",
                    detail="NSA PP-26-4956 explicitly flags EdDSA as non-approved for NSS.",
                    recommendation="Use ECDSA P-384 interim or ML-DSA certificates.",
                )
            )

    findings.append(_hndl_note_finding())
    return findings


def probe_tls_endpoint(
    host: str,
    port: int = 443,
    *,
    timeout: float = 5.0,
    profile: str = "nsa-pp-26-4956",
    server_hostname: str | None = None,
    cafile: str | Path | None = None,
    allow_private: bool = False,
) -> TlsProbeResult:
    """Connect to a TLS endpoint, inspect negotiated parameters and leaf cert, and audit posture.

    Target policy: by default (allow_private=False) only globally reachable
    unicast targets are probed; loopback/private/link-local/multicast/site-local/
    CGNAT/unspecified/reserved and every other non-global address is rejected
    BEFORE any connection attempt (deny-by-default). allow_private=True is
    only for synthetic loopback tests and tightly scoped local administration.

    The host is resolved ONCE; every stage (verified handshake, unverified retry,
    TLS 1.2 fallback probe) connects to that pinned IP address while still
    sending the hostname as SNI. `timeout` is ONE overall deadline for
    all stages including name resolution; stages that no longer fit are
    skipped and reported (TLS-PROBE-BUDGET-EXHAUSTED, tls12_fallback_accepted=None).

    Expected network/cert errors never escape: they return a structured
    TlsProbeResult with probe_error set and the epistemic_note intact; any
    exception while parsing the leaf certificate becomes TLS-CERT-UNPARSEABLE.
    Caller argument errors raise ValueError: an invalid `profile` (unchanged),
    a port outside 1..65535, or a timeout that is not a finite number > 0.
    """
    prof = validate_profile(profile)
    _validate_probe_arguments(port, timeout)
    deadline = time.monotonic() + float(timeout)
    epistemic_note = _build_epistemic_note()
    host_clean = host.strip()
    sni = server_hostname or host_clean

    # --- Target policy: classify before any connection attempt ---
    if (
        not host_clean
        or any(ch.isspace() for ch in host_clean)
        or "/" in host_clean
        or "\\" in host_clean
    ):
        return _probe_error_result(
            host=host,
            port=port,
            profile=prof,
            epistemic_note=epistemic_note,
            probe_error=f"invalid target host {host!r}: expected a bare hostname or IP literal",
            error_finding_id="TLS-PROBE-TARGET-INVALID",
            error_title="Invalid TLS probe target",
            severity="INFO",
        )
    try:
        resolved = _resolve_target_addresses(host_clean, port, deadline=deadline)
    except TimeoutError as exc:
        return _probe_error_result(
            host=host,
            port=port,
            profile=prof,
            epistemic_note=epistemic_note,
            probe_error=f"target resolution for {host_clean!r} exceeded the probe deadline: {exc}",
        )
    except OSError as exc:
        return _probe_error_result(
            host=host,
            port=port,
            profile=prof,
            epistemic_note=epistemic_note,
            probe_error=f"target resolution failed for {host_clean!r}: {exc}",
        )
    if not resolved:
        return _probe_error_result(
            host=host,
            port=port,
            profile=prof,
            epistemic_note=epistemic_note,
            probe_error=f"target resolution returned no usable addresses for {host_clean!r}",
        )
    categories = {"unparseable" if a is None else _classify_ip(a) for a in resolved}
    rejected = sorted(categories & _REJECTED_TARGET_CATEGORIES)
    if rejected and (not allow_private or "unparseable" in categories):
        return _probe_error_result(
            host=host,
            port=port,
            profile=prof,
            epistemic_note=epistemic_note,
            probe_error=(
                f"target {host_clean!r} resolved to non-public address categories {rejected}; "
                "probe refused by default target policy (pass allow_private=True only for "
                "synthetic loopback tests or scoped local administration)"
            ),
            error_finding_id="TLS-PROBE-TARGET-REJECTED",
            error_title="TLS probe target rejected by default target policy",
            error_detail=(
                f"Target {host_clean!r} resolves to {rejected} address(es). Default policy only "
                "probes globally reachable unicast addresses and refuses loopback/private/link-local/"
                "multicast/site-local/CGNAT/unspecified/reserved and other non-global targets before "
                "connecting, to prevent the probe from being used as an internal port-scan/SSRF primitive."
            ),
            severity="INFO",
        )

    # Pinned connect targets: the resolved addresses themselves (IP literals),
    # never the hostname, so no stage triggers a second DNS resolution.
    connect_hosts: list[str] = []
    for addr in resolved:
        text = str(addr)
        if addr is not None and text not in connect_hosts:
            connect_hosts.append(text)
    connect_hosts = connect_hosts[:_MAX_CONNECT_ADDRESSES]

    # --- Connect + handshake with full exception containment ---
    ca_str = str(cafile) if cafile is not None else None
    try:
        verified_ctx = ssl.create_default_context(cafile=ca_str)
    except (OSError, ssl.SSLError, ValueError) as exc:
        return _probe_error_result(
            host=host,
            port=port,
            profile=prof,
            epistemic_note=epistemic_note,
            probe_error=f"failed to build TLS verification context: {exc}",
        )

    cert_verified = True
    verification_error: str | None = None
    version: str | None = None
    cipher: tuple[str, str, int] | None = None
    der_cert: bytes | None = None
    pinned: str | None = None
    need_unverified_retry = False
    connect_error: BaseException | None = None
    for connect_host in connect_hosts:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            version, cipher, der_cert = _connect_and_inspect(
                connect_host, port, server_hostname=sni, timeout=remaining, context=verified_ctx
            )
        except ssl.SSLCertVerificationError as exc:
            cert_verified = False
            verification_error = str(exc)
            need_unverified_retry = True
            pinned = connect_host
            connect_error = None
            break
        except ssl.SSLError as exc:
            # A TLS speaker answered: do not try further addresses.
            pinned = connect_host
            connect_error = exc
            break
        except (OSError, ValueError, OverflowError) as exc:
            connect_error = exc
            continue
        pinned = connect_host
        connect_error = None
        break

    if connect_error is not None or pinned is None:
        # No raw ssl.SSLError/OSError escapes; the fragile
        # 'CERTIFICATE_VERIFY_FAILED' string match was removed —
        # SSLCertVerificationError is handled above.
        if connect_error is None:
            message = "probe deadline exhausted before a connection attempt could complete"
        else:
            message = f"{type(connect_error).__name__}: {connect_error}"
            reason = str(getattr(connect_error, "reason", "") or "").upper()
            if isinstance(connect_error, ssl.SSLError) and reason in _PROTOCOL_REFUSAL_REASONS:
                message += (
                    " (protocol version refused: the endpoint may only support TLS versions below "
                    "this client's TLS 1.2 minimum; legacy versions are not actively probed)"
                )
        return _probe_error_result(
            host=host,
            port=port,
            profile=prof,
            epistemic_note=epistemic_note,
            probe_error=message,
        )

    if need_unverified_retry:
        unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        remaining = deadline - time.monotonic()
        try:
            if remaining <= 0:
                raise TimeoutError("probe deadline exhausted before the unverified retry")
            version, cipher, der_cert = _connect_and_inspect(
                pinned, port, server_hostname=sni, timeout=remaining, context=unverified_ctx
            )
        except (OSError, ValueError, OverflowError) as exc2:
            return _probe_error_result(
                host=host,
                port=port,
                profile=prof,
                epistemic_note=epistemic_note,
                probe_error=f"unverified retry after certificate verification failure failed: {exc2}",
                cert_verified=False,
                verification_error=verification_error,
            )

    cipher_name = cipher[0] if cipher is not None else None
    cipher_proto = cipher[1] if cipher is not None else None
    cipher_bits = int(cipher[2]) if cipher is not None else None

    # --- Leaf certificate parsing with containment ---
    # cryptography parses lazily and raises more than ValueError on hostile
    # input (KeyError, TypeError, DuplicateExtension, InvalidVersion, ...), so
    # every exception from parsing is contained and reported honestly.
    leaf_cert: TlsCertificateInfo | None = None
    cert_parse_error: str | None = None
    if der_cert:
        try:
            leaf_cert = _parse_leaf_certificate(der_cert)
        except Exception as exc:
            cert_parse_error = f"{type(exc).__name__}: {exc}"

    budget_exhausted = False
    remaining = deadline - time.monotonic()
    if remaining > 0:
        tls12_fallback = _check_tls12_fallback(pinned, port, server_hostname=sni, timeout=remaining)
        if tls12_fallback is None and time.monotonic() >= deadline:
            budget_exhausted = True
    else:
        tls12_fallback = None
        budget_exhausted = True

    findings = _evaluate_probe_findings(
        profile=prof,
        cert_verified=cert_verified,
        verification_error=verification_error,
        negotiated_version=version,
        cipher_name=cipher_name,
        tls12_fallback_accepted=tls12_fallback,
        leaf_cert=leaf_cert,
    )
    if cert_parse_error is not None:
        findings.append(
            TlsProbeFinding(
                finding_id="TLS-CERT-UNPARSEABLE",
                severity="MEDIUM",
                title="Leaf certificate could not be parsed",
                detail=(
                    f"Handshake completed but leaf certificate parsing failed: {cert_parse_error}. "
                    "Leaf key/validity details are honestly reported as unknown."
                ),
                recommendation="Inspect the endpoint certificate chain manually with OpenSSL/ASN.1 tooling.",
            )
        )
    if budget_exhausted:
        findings.append(
            TlsProbeFinding(
                finding_id="TLS-PROBE-BUDGET-EXHAUSTED",
                severity="INFO",
                title="Overall probe deadline reached before the TLS 1.2 fallback probe completed",
                detail=(
                    f"The single overall deadline (timeout={float(timeout):g}s) was used up by earlier "
                    "stages; tls12_fallback_accepted is reported as None (unknown), not as refused."
                ),
                recommendation="Re-run with a larger timeout to complete the fallback probe.",
            )
        )

    return TlsProbeResult(
        host=host,
        port=port,
        profile=prof,
        probed_at=datetime.now(UTC).isoformat(),
        cert_verified=cert_verified,
        verification_error=verification_error,
        negotiated_version=version,
        cipher_name=cipher_name,
        cipher_protocol=cipher_proto,
        cipher_bits=cipher_bits,
        tls12_fallback_accepted=tls12_fallback,
        leaf_cert=leaf_cert,
        openssl_version=ssl.OPENSSL_VERSION,
        pq_kex_probed=False,
        pq_kex_status="UNVERIFIED (stdlib ssl cannot inspect TLS 1.3 ServerHello key_share group)",
        epistemic_note=epistemic_note,
        findings=findings,
        probe_error=cert_parse_error,
    )
