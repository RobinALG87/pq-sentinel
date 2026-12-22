"""Infrastructure Quantum & AI-Cryptanalysis Posture Scanner and CycloneDX 1.6 CBOM Exporter.

Prototype (beta); aligns with NSA PP-26-4956, CNSA 2.0, EU NIS2, NCSC UK.

Hardening summary:
  - Line-based linear parsing replacing ReDoS-prone whole-file regexes; per-family comment
    stripping; Caddy/space TLS syntax; legacy PEM Proc-Type/DEK-Info handling; reparse-point
    skip + identity dedup + confinement revalidation; bounded per-file work.
  - Family-aware quote tracking in _strip_comment (backslash escapes for
    nginx/TOML-basic/YAML-double-quoted strings and YAML '' single-quote doubling), so active
    tokens behind escaped quotes are not stripped as comments; _scan_json_bytes accepts
    .pqk/.json content with leading whitespace before a UTF-8 BOM.
  - Weak-cipher reporting is bounded per distinct token (dedup per file +
    MAX_WEAK_CIPHER_TOKENS_PER_FILE cap with honest CFG-WEAK-CIPHER-TRUNCATED note), so a
    file enabling both RC4 and MD5 surfaces both.
  - Linear YAML null cleaner; per-block / per-file exception containment; private-key parse
    CPU cap; fd-based read with type + identity checks, walk errors, unstatable/ino-0
    handling and an honest nothing-inspected note; negation-, path- and YAML-null-aware
    weak-token detection, Apache '-SSLv3' negation, generic 'groups'/'curves' needing a TLS
    group name, LF-only config line splitting and nginx token-start comment/quote rules;
    OpenSSL-name CBC/static-RSA classification; bool suite_id; RFC 9562 CBOM serial.
WARNING: Local research prototype only. Never execute scanned files.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
import os
import re
import ssl
import stat
import struct
import threading
import uuid
import warnings
from importlib import metadata as importlib_metadata
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dh,
    ec,
    ed448,
    ed25519,
    rsa,
    x448,
    x25519,
)

from .envelope import inspect_envelope
from .errors import EnvelopeFormatError
from .keys import KEY_FORMAT_VERSION
from .policy import POLICY_FORMAT_VERSION
from .suites import SUITE_BY_ID, SuiteSpec


# `dsa` was deprecated in cryptography 51.0.0; resolve lazily and thread-safely
# under a module lock so normal CLI invocations emit no deprecation noise and
# future removals degrade cleanly without global warning-filter races.
_DSA_TYPES_LOCK = threading.Lock()
_DSA_TYPES_CACHE: tuple[type[Any], ...] | None = None


def _dsa_public_key_types() -> tuple[type[Any], ...]:
    global _DSA_TYPES_CACHE
    cached = _DSA_TYPES_CACHE
    if cached is not None:
        return cached
    with _DSA_TYPES_LOCK:
        if _DSA_TYPES_CACHE is not None:
            return _DSA_TYPES_CACHE
        try:
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", category=UserWarning, module=r"cryptography\.")
                warnings.filterwarnings("ignore", category=DeprecationWarning, module=r"cryptography\.")
                from cryptography.hazmat.primitives.asymmetric import dsa as _dsa

                resolved: tuple[type[Any], ...] = (_dsa.DSAPublicKey,)
        except (ImportError, AttributeError):
            resolved = ()
        _DSA_TYPES_CACHE = resolved
        return resolved

SUPPORTED_PROFILES: frozenset[str] = frozenset(
    {"nsa-pp-26-4956", "cnsa-2.0", "eu-nis2", "ncsc-uk"}
)

SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
)

SEVERITY_ORDER: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 7,
    "LOW": 2,
    "INFO": 0,
}

ENVELOPE_EXTENSIONS: frozenset[str] = frozenset({".pqev1", ".pqev2"})
PEM_EXTENSIONS: frozenset[str] = frozenset({".pem", ".crt", ".cer", ".key"})
CONFIG_EXTENSIONS: frozenset[str] = frozenset({".conf", ".cfg", ".yaml", ".yml", ".toml"})
# JSON-dispatched extensions. ".pqk" is the pqenv vault container extension
# (`save_vault` writes `*.key.pqk`); extension-only ".json" dispatch
# would miss every .pqk vault. Transient
# ".pqktmp" temp files are deliberately NOT scanned (atomic-save remnants;
# scanning them would double-count in-flight saves). Content is additionally
# gated inside _scan_json_bytes (JSON-object sniff + strict parse), so binary
# or garbage content under these extensions is skipped without findings.
JSON_EXTENSIONS: frozenset[str] = frozenset({".json", ".pqk"})
# Anchored, linear content gate for JSON-dispatched files: optional UTF-8 BOM /
# ASCII whitespace followed by '{'. Single quantified character class + literal:
# O(n) worst case, no ambiguous backtracking.
_JSON_OBJECT_HEAD_RE = re.compile(rb"[\xef\xbb\xbf \t\r\n\f\v]*\{")
CONFIG_FILENAMES: frozenset[str] = frozenset({"nginx.conf", "caddyfile"})

# --- Line-based scanning primitives ------------------------------------------
# Quadratic/cubic ReDoS was reproduced in the previous whole-file
# regexes (PEM_BLOCK_RE, CBC_OR_STATIC_RSA_RE, TLS_GROUPS_LINE_RE). All detection
# below is line-based: per-line work is linear in the line length, so per-file
# work is O(file bytes). No whole-file MULTILINE regex with ambiguous
# quantifiers remains in the scanning path.

# Config file families determine comment syntax (comments are stripped per family).
_CONFIG_FAMILY_BY_SUFFIX: dict[str, str] = {
    ".conf": "nginx",
    ".cfg": "nginx",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
}
_CONFIG_FAMILY_BY_FILENAME: dict[str, str] = {
    "nginx.conf": "nginx",
    "caddyfile": "nginx",  # Caddyfiles use '#' comments like nginx
}

# Per-line token patterns. All are literal alternations or single-char
# quantifiers: linear in the line length (no nested/ambiguous quantifiers).
_PROTOCOL_TOKEN_RE = re.compile(
    r"\b(ssl\s?v?\s?[23](?:\s?\.\s?0)?|tls\s?v?\s?1(?:\s?\.\s?[0-3])?)(?![0-9.])",
    re.IGNORECASE,
)
# Single optional whitespace per gap (mirrors _PROTOCOL_TOKEN_RE, whose
# matches are the only inputs). The previous `\s*v?\s*` pair was ambiguous and
# quadratic under fullmatch on long whitespace runs (66 s at 64 KB, measured).
_PROTOCOL_PARTS_RE = re.compile(r"(ssl|tls)\s?v?\s?([0-9])(?:\s?\.\s?([0-9]))?", re.IGNORECASE)
_WEAK_CIPHER_TOKEN_RE = re.compile(
    r"\b(RC4|3DES|DES-CBC3|DES-CBC|EXPORT|EXP|ANULL|ENULL|NULL|MD5)\b",
    re.IGNORECASE,
)
# Bound for per-file weak-cipher findings:
# reporting is per DISTINCT token (deduplicated per file), and the token regex
# above is a finite literal alternation — at most 10 distinct values can ever
# match today — so this cap never triggers with the current pattern; it bounds
# per-file noise/DoS if the alternation ever grows. Exceeding it emits an
# honest CFG-WEAK-CIPHER-TRUNCATED INFO finding instead of unbounded output.
MAX_WEAK_CIPHER_TOKENS_PER_FILE: int = 16

_EARLY_DATA_LINE_RE = re.compile(
    r"(?:\bssl_early_data\s+on\b|\bearly_data\s*[:=]\s*true\b|\bmax_early_data_size\s+[1-9]\d*\b)",
    re.IGNORECASE,
)
_PQ_TLS_GROUP_TOKEN_RE = re.compile(
    r"\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|P384MLKEM1024|X25519Kyber768Draft00|MLKEM(?:768|1024))\b",
    re.IGNORECASE,
)
_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9_-]+")
# Cipher-string words (OpenSSL / IANA suite names, keywords). Single character
# class with one quantifier: linear, no backtracking.
_CIPHER_WORD_RE = re.compile(r"[A-Za-z0-9_-]+")
# Classical TLS key-exchange group / curve names. Used only to decide whether a
# GENERIC 'groups'/'curves' directive is actually a TLS group list (otherwise a
# Kubernetes RBAC 'groups:' list would produce a HIGH missing-PQ-group finding).
# Literal alternation with optional single characters: linear.
_TLS_GROUP_NAME_RE = re.compile(
    r"\b(x25519|x448|p-?256|p-?384|p-?521|prime256v1|secp256r1|secp384r1|secp521r1"
    r"|ffdhe(?:2048|3072|4096|6144|8192)|brainpoolp(?:256|384|512)r1(?:tls13)?)\b",
    re.IGNORECASE,
)
_PEM_BEGIN_LINE_RE = re.compile(r"^-----BEGIN ([A-Z0-9 ]+)-----[ \t]*$")
_PEM_END_LINE_RE = re.compile(r"^-----END ([A-Z0-9 ]+)-----[ \t]*$")

_GROUPS_DIRECTIVE_WORDS: tuple[str, ...] = (
    "ssl_ecdh_curve",
    "groups",
    "curves",
    "curve_preferences",
    "key_exchange_groups",
)
# Generic words that are TLS group directives only when they list TLS groups.
_GENERIC_GROUPS_DIRECTIVE_WORDS: frozenset[str] = frozenset({"groups", "curves"})

# Characters after which a leading '!' / '-' is an OpenSSL / Apache negation
# operator (cipher-string or protocol list separator, quote, assignment).
_NEGATION_BOUNDARY_CHARS: frozenset[str] = frozenset(" \t:,;'\"=([{")

# Bound CPU spent validating private keys per file. cryptography validates
# RSA private keys on load (~0.2 s per RSA-2048, ~1.5 s per RSA-4096 on the
# reference host, measured); 39 RSA-2048 blocks in one 64 KB file took 7.6 s. Skipping
# that validation (unsafe_skip_rsa_key_validation) would weaken key checks and
# is NOT used. Blocks beyond the cap or above the size bound are not parsed and
# are reported via an honest SCAN-TRUNCATED-KEY-CAP INFO finding.
MAX_PRIVATE_KEY_PARSES_PER_FILE: int = 4
MAX_PRIVATE_KEY_PEM_BYTES: int = 4096  # fits RSA-4096 PKCS#8 / traditional PEM (~3.3 KB)

_DEGRADED_PROTOCOLS: frozenset[str] = frozenset({"SSLV2", "SSLV3", "TLSV1.0", "TLSV1.1"})


def _config_family(name_lower: str, suffix: str) -> str:
    """Return the comment-syntax family for a config file name/suffix."""
    return _CONFIG_FAMILY_BY_FILENAME.get(name_lower) or _CONFIG_FAMILY_BY_SUFFIX.get(suffix, "nginx")


# Families whose double-quoted ("basic") strings honor backslash escapes per their
# documented quoting rules: nginx quoted strings, TOML basic strings and YAML
# double-quoted scalars all treat \" as an escaped quote that does NOT close the
# string (without this, active value content behind an escaped
# quote was misclassified as a comment and stripped from the audit).
_BACKSLASH_ESCAPE_DOUBLE_QUOTE_FAMILIES: frozenset[str] = frozenset({"nginx", "toml", "yaml"})


def _strip_comment(line: str, family: str) -> str:
    """Remove the comment portion of one config line (linear, quote-aware scan).

    Family-aware quote tracking: the tracker mirrors
    each family's documented quoting rules so that active values hiding behind
    an escaped quote are not misclassified as comments:
    - double-quoted strings in nginx / TOML-basic / YAML-double-quoted scalars
      honor backslash escapes (a backslash consumes the next character verbatim,
      so \\\" does not close the string);
    - YAML single-quoted scalars escape a quote by doubling it ('' stays inside
      the scalar; a lone ' closes it);
    - TOML literal ('...') strings have no escapes and no doubling: ' closes;
    - nginx-family (nginx, Caddyfile, .conf/.cfg) follows nginx's tokenizer
      (ngx_conf_read_token, from reading the nginx source): a quote or '#' is special only
      at the START of a token (line start, or after whitespace / ';' / '{' /
      '}'). So 'HIGH#x' and "it's" are plain text, a single-quoted token
      ('...', backslash escapes honoured) can contain '#', and only a '#' that
      starts a token begins a comment.
    Single left-to-right pass with O(1) work per character: linear in the line
    length, no regex, no backtracking (linear-time behavior preserved).
    """
    out: list[str] = []
    in_single = False
    in_double = False
    prev = " "
    backslash_escapes = family in _BACKSLASH_ESCAPE_DOUBLE_QUOTE_FAMILIES
    yaml_quote_doubling = family == "yaml"
    nginx_tokens = family == "nginx"
    single_backslash_escapes = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_double:
            out.append(ch)
            if ch == "\\" and backslash_escapes and i + 1 < n:
                # Escaped character inside a basic/double-quoted string: emit it
                # verbatim without letting it change the quote state.
                i += 1
                out.append(line[i])
            elif ch == '"':
                in_double = False
        elif in_single:
            out.append(ch)
            if ch == "\\" and single_backslash_escapes and i + 1 < n:
                i += 1
                out.append(line[i])
            elif ch == "'":
                if yaml_quote_doubling and i + 1 < n and line[i + 1] == "'":
                    # YAML '': escaped quote — the scalar stays open.
                    i += 1
                    out.append(line[i])
                else:
                    in_single = False
        elif ch == '"':
            in_double = True
            out.append(ch)
        elif ch == "'" and (
            family in {"yaml", "toml"} or (nginx_tokens and (not out or prev in " \t;{}"))
        ):
            in_single = True
            single_backslash_escapes = nginx_tokens
            out.append(ch)
        elif ch == "#":
            if family == "yaml" and out and prev not in " \t":
                # YAML: '#' only starts a comment at line start or after separation space.
                out.append(ch)
            elif nginx_tokens and out and prev not in " \t;{}":
                # nginx: '#' inside a token (e.g. 'HIGH#x') is not a comment.
                out.append(ch)
            else:
                break
        else:
            out.append(ch)
        prev = out[-1]
        i += 1
    return "".join(out)


def _clean_yaml_null_values(line: str) -> str:
    """Remove YAML null literals used as mapping values (fixes 'owner: null' false positive).

    Linear replacement for the former regex
    ``^(\\s*(?:-\\s+)?[^:\\n]+?:\\s*)(?:null|~)\\s*$`` which backtracked
    quadratically on long colon-less lines (1.1 s at 8 KB, 73.5 s at 64 KB, measured).
    Same semantics: the key is everything before the FIRST colon and must be
    non-empty; if the value after it is exactly null/~ (any case, surrounding
    whitespace ignored), the value is dropped and the separating whitespace kept.
    """
    idx = line.find(":")
    if idx <= 0 or "\n" in line:
        return line
    value = line[idx + 1 :]
    stripped = value.strip()
    if stripped.lower() not in {"null", "~"}:
        return line
    lead = len(value) - len(value.lstrip())
    return line[: idx + 1] + value[:lead]


def _canon_protocol(token: str) -> str | None:
    """Canonicalize a detected protocol token to SSLV2/SSLV3/TLSV1.0..TLSV1.3."""
    m = _PROTOCOL_PARTS_RE.fullmatch(token)
    if m is None:
        return None
    family = m.group(1).upper()
    major = m.group(2)
    minor = m.group(3)
    if family == "SSL":
        if major not in {"2", "3"}:
            return None
        return f"SSLV{major}"
    if major != "1":
        return None
    return f"TLSV1.{minor or '0'}"


@functools.lru_cache(maxsize=1)
def _openssl_cipher_meta() -> dict[str, tuple[str, str]]:
    """Map local-OpenSSL cipher-suite names to (symmetric, key-exchange) metadata.

    OpenSSL-style names such as 'ECDHE-RSA-AES128-SHA256' (CBC) or
    'AES128-GCM-SHA256' (static-RSA key exchange) carry no 'CBC'/'TLS_RSA_'
    marker, so substring rules miss them. The local OpenSSL
    build's own cipher table is used as the authority (for this build only; a
    name unknown to the local build falls back to the substring rules).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    meta: dict[str, tuple[str, str]] = {}
    for entry in ctx.get_ciphers():
        name = str(entry.get("name") or "").upper()
        if name:
            meta[name] = (str(entry.get("symmetric") or ""), str(entry.get("kea") or ""))
    return meta


def _cipher_name_is_cbc_or_static_rsa(name: str) -> bool:
    """True for CBC-mode or static-RSA (no forward secrecy) cipher-suite names."""
    upper = name.upper()
    if upper.startswith("TLS_RSA_WITH_"):
        return True
    if any(part.startswith("CBC") for part in re.split(r"[-_]", upper)):
        return True
    meta = _openssl_cipher_meta().get(upper)
    if meta is not None:
        symmetric, kea = meta
        if symmetric.endswith("-cbc") or kea == "kx-rsa":
            return True
    return False


def _is_negated_at(line: str, start: int) -> bool:
    """True if the token starting at `start` is prefixed by an OpenSSL/Apache
    negation operator ('!X' removes permanently, '-X' removes / disables).
    '+X' only reorders and stays enabled, so it is NOT treated as negation."""
    if start <= 0 or line[start - 1] not in "!-":
        return False
    return start == 1 or line[start - 2] in _NEGATION_BOUNDARY_CHARS


def _find_cbc_or_static_rsa_token(line: str) -> str | None:
    """Linear token scan replacing the quadratic CBC_OR_STATIC_RSA_RE.

    A word is a CBC/static-RSA suite when a '-'/'_'-separated part
    starts with 'CBC' (not a bare substring: 'abcbc.example.org' is a hostname),
    when it is an IANA 'TLS_RSA_WITH_*' name, or when the local OpenSSL cipher
    table says so. Negated entries ('!X', ':-X') and words adjacent to '/' or
    '.' (paths, hostnames) are inactive.
    """
    for m in _CIPHER_WORD_RE.finditer(line):
        tok = m.group(0)
        start = m.start()
        if tok.startswith("-"):
            # The word class includes '-', so an Apache/OpenSSL '-X' removal
            # operator is part of the match: strip it and test the boundary.
            if start == 0 or line[start - 1] in _NEGATION_BOUNDARY_CHARS:
                continue
            tok = tok.lstrip("-")
            start = m.end() - len(tok)
        if not tok or _is_negated_at(line, start):
            continue
        before = line[start - 1] if start > 0 else ""
        after = line[m.end()] if m.end() < len(line) else ""
        if (before and before in "/.") or (after and after in "/."):
            continue
        if _cipher_name_is_cbc_or_static_rsa(tok):
            return tok
    return None


def _word_boundary(rest: str) -> bool:
    return not rest or not (rest[0].isalnum() or rest[0] == "_")


def _groups_directive(line: str) -> tuple[str, str] | None:
    """Classify a TLS groups/curves directive line.

    Returns ('specific', rest) for TLS-only directive names (ssl_ecdh_curve,
    curve_preferences, key_exchange_groups, ssl_conf_command Groups),
    ('generic', rest) for the generic words 'groups'/'curves' (which only count
    when they actually list TLS groups), or None.
    """
    stripped = line.lstrip(" \t")
    if not stripped or stripped.startswith("#"):
        return None
    low = stripped.lower()
    for word in _GROUPS_DIRECTIVE_WORDS:
        if low.startswith(word) and _word_boundary(low[len(word):]):
            kind = "generic" if word in _GENERIC_GROUPS_DIRECTIVE_WORDS else "specific"
            return kind, stripped[len(word):]
    if low.startswith("ssl_conf_command"):
        rest = low[len("ssl_conf_command"):].lstrip(" \t")
        if rest.startswith("groups") and _word_boundary(rest[len("groups"):]):
            return "specific", rest[len("groups"):]
    return None


def _is_groups_directive_line(line: str) -> bool:
    """Line-based replacement for the quadratic TLS_GROUPS_LINE_RE."""
    return _groups_directive(line) is not None


def _lists_tls_group(text: str) -> bool:
    return bool(_TLS_GROUP_NAME_RE.search(text) or _PQ_TLS_GROUP_TOKEN_RE.search(text))


def _weak_token_inactive(line: str, m: re.Match[str], family: str) -> bool:
    """Decide whether a weak-cipher token match is NOT an enabled cipher.

    - OpenSSL negation: 'HIGH:!aNULL:!MD5' (nginx default) and '-RC4' remove
      the token; '+X' only reorders and stays active;
    - path / hostname context: '/dev/null', 'md5.example' (adjacent '/' or '.');
    - shell 'export' keyword as the first word of a line ('export PATH=...');
    - YAML bare null scalars ('- null', '{k: null}', '[a, NULL]') are nulls,
      not the NULL cipher (quoted "NULL" or 'NULL-SHA' stay active).
    """
    start, end = m.start(1), m.end(1)
    if _is_negated_at(line, start):
        return True
    before = line[start - 1] if start > 0 else ""
    after = line[end] if end < len(line) else ""
    if (before and before in "/.") or (after and after in "/."):
        return True
    tok = m.group(1).upper()
    if tok in {"EXPORT", "EXP"} and not line[:start].strip() and after in {" ", "\t"}:
        return True
    if (
        family == "yaml"
        and tok == "NULL"
        and m.group(1) in {"null", "Null", "NULL"}
        and before in {"", " ", "\t", "[", "{", ","}
        and after in {"", " ", "\t", "]", "}", ","}
    ):
        return True
    return False


def _iter_pem_blocks(raw: bytes, max_lines: int) -> tuple[list[tuple[str, list[str]]], bool]:
    """Linear line-based PEM block extractor (replaces the cubic PEM_BLOCK_RE).

    Returns (blocks, truncated); each block is (label, inner_lines). Legacy
    'Proc-Type:'/'DEK-Info:' header lines stay inside inner_lines so both the
    DES/3DES detection and cryptography's traditional-OpenSSL parser see them
    (previously such blocks never matched at all).
    """
    text = raw.decode("ascii", errors="replace")
    blocks: list[tuple[str, list[str]]] = []
    label: str | None = None
    buf: list[str] = []
    truncated = False
    for idx, line in enumerate(text.splitlines()):
        if idx >= max_lines:
            truncated = True
            break
        if label is None:
            m_begin = _PEM_BEGIN_LINE_RE.match(line)
            if m_begin is not None:
                label = m_begin.group(1)
                buf = []
        else:
            m_end = _PEM_END_LINE_RE.match(line)
            if m_end is not None and m_end.group(1) == label:
                blocks.append((label, buf))
                label = None
                buf = []
            else:
                buf.append(line)
    return blocks, truncated


def validate_profile(profile: str) -> str:
    """Validate and normalize a compliance profile name."""
    norm = profile.strip().lower()
    if norm not in SUPPORTED_PROFILES:
        opts = ", ".join(sorted(SUPPORTED_PROFILES))
        raise ValueError(f"Unsupported compliance profile {profile!r}. Supported: {opts}")
    return norm


@dataclass(frozen=True, slots=True)
class PostureFinding:
    """One actionable cryptographic posture finding."""

    finding_id: str
    severity: str
    category: str
    file_path: str
    title: str
    detail: str
    recommendation: str
    algorithm: str | None = None
    profile_rule: str | None = None
    evidence_level: str = "E1"

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "severity": self.severity,
            "category": self.category,
            "file_path": self.file_path,
            "title": self.title,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "algorithm": self.algorithm,
            "profile_rule": self.profile_rule,
            "evidence_level": self.evidence_level,
        }


@dataclass(frozen=True, slots=True)
class CryptoAsset:
    """Discovered cryptographic asset formatted for CycloneDX 1.6 CBOM export."""

    bom_ref: str
    name: str
    asset_type: str
    algorithm: str
    location: str
    primitive: str | None = None
    parameter_set: str | None = None
    classical_security_level: int | None = None
    nist_quantum_security_level: int | None = None
    oid: str | None = None
    quantum_safe: bool = False
    hybrid: bool = False
    extra_properties: dict[str, str] = field(default_factory=dict)

    def to_cyclonedx_component(self) -> dict[str, Any]:
        crypto_props: dict[str, Any] = {"assetType": self.asset_type}
        if self.oid is not None:
            crypto_props["oid"] = self.oid

        if self.asset_type == "algorithm":
            alg_props: dict[str, Any] = {}
            if self.primitive is not None:
                alg_props["primitive"] = self.primitive
            if self.parameter_set is not None:
                alg_props["parameterSetIdentifier"] = self.parameter_set
            if self.classical_security_level is not None:
                alg_props["classicalSecurityLevel"] = self.classical_security_level
            if self.nist_quantum_security_level is not None:
                alg_props["nistQuantumSecurityLevel"] = self.nist_quantum_security_level
            crypto_props["algorithmProperties"] = alg_props
        elif self.asset_type == "certificate":
            cert_props: dict[str, Any] = {}
            for key in ("subjectName", "issuerName", "notValidBefore", "notValidAfter"):
                if key in self.extra_properties:
                    cert_props[key] = self.extra_properties[key]
            if cert_props:
                crypto_props["certificateProperties"] = cert_props
        elif self.asset_type == "related-crypto-material":
            mat_props: dict[str, Any] = {
                "type": self.extra_properties.get("materialType", "other"),
            }
            if "keyId" in self.extra_properties:
                mat_props["id"] = self.extra_properties["keyId"]
            crypto_props["relatedCryptoMaterialProperties"] = mat_props
        elif self.asset_type == "protocol":
            proto_props: dict[str, Any] = {
                "type": self.extra_properties.get("protocolType", "tls"),
            }
            if "protocolVersion" in self.extra_properties:
                proto_props["version"] = self.extra_properties["protocolVersion"]
            crypto_props["protocolProperties"] = proto_props

        props_list: list[dict[str, str]] = [
            {"name": "pqenv:algorithm", "value": self.algorithm},
            {"name": "pqenv:quantumSafe", "value": str(self.quantum_safe).lower()},
            {"name": "pqenv:hybrid", "value": str(self.hybrid).lower()},
        ]
        for k, v in sorted(self.extra_properties.items()):
            if k not in {"subjectName", "issuerName", "notValidBefore", "notValidAfter", "materialType", "keyId", "protocolType", "protocolVersion"}:
                props_list.append({"name": f"pqenv:{k}", "value": v})

        return {
            "type": "cryptographic-asset",
            "bom-ref": self.bom_ref,
            "name": self.name,
            "cryptoProperties": crypto_props,
            "evidence": {
                "occurrences": [{"location": self.location}],
            },
            "properties": props_list,
        }


@dataclass(slots=True)
class PostureReport:
    """Aggregated cryptographic posture assessment report."""

    target: str
    profile: str
    scanned_files: int
    skipped_files: int
    readiness_score: int
    severity_counts: dict[str, int]
    findings: list[PostureFinding]
    assets: list[CryptoAsset]
    generated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "profile": self.profile,
            "generated_at": self.generated_at,
            "scanned_files": self.scanned_files,
            "skipped_files": self.skipped_files,
            "readiness_score": self.readiness_score,
            "severity_counts": dict(self.severity_counts),
            "findings": [f.to_dict() for f in self.findings],
            "assets_count": len(self.assets),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"


def export_cyclonedx_cbom(report: PostureReport) -> dict[str, Any]:
    """Export a PostureReport into a CycloneDX 1.6 Cryptography Bill of Materials (CBOM) JSON dict."""
    # Deterministic RFC 9562 name-based (v5) UUID. The previous raw
    # SHA-256 truncation produced UUIDs with invalid version/variant bits.
    seed = f"pqenv-cbom|{report.target}|{report.profile}|{report.generated_at}"
    serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, seed)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": report.generated_at,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "pqenv-posture",
                        "version": _tool_version(),
                    }
                ]
            },
            "properties": [
                {"name": "pqenv:profile", "value": report.profile},
                {"name": "pqenv:target", "value": report.target},
                {"name": "pqenv:readinessScore", "value": str(report.readiness_score)},
                {"name": "pqenv:scannedFiles", "value": str(report.scanned_files)},
            ],
        },
        "components": [asset.to_cyclonedx_component() for asset in report.assets],
    }


@functools.lru_cache(maxsize=1)
def _tool_version() -> str:
    """Installed pqenv distribution version for CBOM metadata (was hard-coded '0.1.0')."""
    try:
        return importlib_metadata.version("pqenv")
    except importlib_metadata.PackageNotFoundError:
        return "unknown"


def _make_bom_ref(prefix: str, location: str, label: str, idx: int) -> str:
    h = hashlib.sha256(f"{prefix}|{location}|{label}|{idx}".encode()).hexdigest()[:12]
    return f"{prefix}-{h}"


def _identity_from_stat(st: Any) -> tuple[int, int] | None:
    """(st_dev, st_ino) identity, or None when the filesystem reports no inode.

    FAT/exFAT and some network filesystems report st_ino == 0; treating
    (dev, 0) as an identity collapsed every file into one and silently skipped
    all but the first.
    """
    ino = int(getattr(st, "st_ino", 0) or 0)
    if ino == 0:
        return None
    return (int(getattr(st, "st_dev", 0) or 0), ino)


def _stat_is_link_or_reparse(st: Any) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0) or 0
    reparse_bit = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse_bit)


_READ_FLAGS: int = (
    os.O_RDONLY
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


def _read_file_checked(
    path: Path,
    max_file_bytes: int,
    *,
    expected_identity: tuple[int, int] | None = None,
    allow_link: bool = False,
) -> tuple[bytes | None, str]:
    """Bounded, fd-based read with type and identity checks (TOCTOU-safe).

    Returns (data, "ok") or (None, reason) with reason one of "unstatable",
    "not-regular", "oversized", "changed", "unreadable". Never raises OSError.

    - the path is lstat'ed first: links/reparse points and non-regular files
      (FIFOs, devices) are refused unless `allow_link` (explicit single-file
      target outside any confinement root, documented M29 behaviour);
    - the file is opened by descriptor (O_NOFOLLOW / O_NONBLOCK where the
      platform has them; Windows has neither, so the identity checks below are
      the guard there) and fstat'ed: it must still be a regular file with the
      same (dev, ino) identity as the lstat AND as the walk-time identity
      (`expected_identity`), so a swap after the confinement check is refused;
    - at most max_file_bytes + 1 bytes are read.
    Residual (documented): filesystems without inode numbers (st_ino == 0) get
    no identity comparison.
    """
    try:
        st = os.stat(path) if allow_link else os.lstat(path)
    except OSError:
        return None, "unstatable"
    if (not allow_link and _stat_is_link_or_reparse(st)) or not stat.S_ISREG(st.st_mode):
        return None, "not-regular"
    if st.st_size > max_file_bytes:
        return None, "oversized"
    pre_identity = _identity_from_stat(st)
    if expected_identity is not None and pre_identity is not None and pre_identity != expected_identity:
        return None, "changed"
    try:
        fd = os.open(path, _READ_FLAGS)
    except OSError:
        return None, "unreadable"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "not-regular"
        post_identity = _identity_from_stat(fst)
        if pre_identity is not None and post_identity is not None and post_identity != pre_identity:
            return None, "changed"
        chunks: list[bytes] = []
        remaining = max_file_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    except OSError:
        return None, "unreadable"
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > max_file_bytes:
        return None, "oversized"
    return data, "ok"


def _read_bounded(path: Path, max_file_bytes: int) -> bytes | None:
    """Safely read up to `max_file_bytes` (backward-compatible wrapper; None on any refusal)."""
    data, _reason = _read_file_checked(path, max_file_bytes)
    return data


def _b64url_uint_bits(val: str) -> int | None:
    try:
        padded = val + "=" * ((4 - len(val) % 4) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        return None
    if not raw:
        return None
    return int.from_bytes(raw, "big").bit_length()


def _assess_suite_against_profile(
    suite: SuiteSpec,
    *,
    profile: str,
    location: str,
    category: str,
    findings: list[PostureFinding],
) -> None:
    sid_hex = f"0x{int(suite.suite_id):04x}"
    if profile == "nsa-pp-26-4956":
        if int(suite.suite_id) == 0x0001:
            findings.append(
                PostureFinding(
                    finding_id="PP26-SUITE-0001-INTERIM",
                    severity="LOW",
                    category=category,
                    file_path=location,
                    title=f"Interim hybrid suite {suite.name} ({sid_hex}) uses 256-bit classical hedge",
                    detail=(
                        "Suite 0x0001 pairs ML-KEM-768 + X25519 (analogous to X25519MLKEM768, "
                        "explicitly allowed as interim under NSA PP-26-4956) with ML-DSA-65 + Ed25519."
                    ),
                    recommendation=(
                        "Plan migration to 0x0002 (ML-KEM-1024 + P-384 + ML-DSA-87 + ECDSA-P384) "
                        "or 0x0003 (CNSA 2.0 pure PQ) for long-lived high-assurance NSS."
                    ),
                    algorithm=suite.name,
                    profile_rule="NSA PP-26-4956",
                )
            )
        else:
            findings.append(
                PostureFinding(
                    finding_id="PP26-SUITE-COMPLIANT",
                    severity="INFO",
                    category=category,
                    file_path=location,
                    title=f"Compliant PQ/hybrid suite {suite.name} ({sid_hex})",
                    detail=f"Uses {suite.pq_kem} and {suite.pq_sig} with {suite.aead}.",
                    recommendation="No action required; continue enforcing monotonic suite retirement.",
                    algorithm=suite.name,
                    profile_rule="NSA PP-26-4956",
                )
            )
    elif profile == "cnsa-2.0":
        if suite.pq_kem != "ML-KEM-1024" or suite.pq_sig != "ML-DSA-87":
            findings.append(
                PostureFinding(
                    finding_id="CNSA2-SUITE-LEVEL",
                    severity="HIGH",
                    category=category,
                    file_path=location,
                    title=f"Suite {suite.name} ({sid_hex}) below CNSA 2.0 parameter target",
                    detail=(
                        f"Uses {suite.pq_kem} / {suite.pq_sig}; CNSA 2.0 specifies ML-KEM-1024 "
                        "and ML-DSA-87 (category 5)."
                    ),
                    recommendation="Migrate to suite 0x0003 (pqonly-mlkem1024-cnsa2) or 0x0002.",
                    algorithm=suite.name,
                    profile_rule="CNSA 2.0",
                )
            )
        elif suite.classical_kem not in (None, "ECDH-P384"):
            findings.append(
                PostureFinding(
                    finding_id="CNSA2-CLASSICAL-HEDGE",
                    severity="MEDIUM",
                    category=category,
                    file_path=location,
                    title=f"Suite {suite.name} ({sid_hex}) includes non-CNSA classical component",
                    detail=f"Classical component {suite.classical_kem}/{suite.classical_sig} is outside CNSA 2.0.",
                    recommendation="Use 0x0003 (pure ML-KEM-1024 / ML-DSA-87) or 0x0002 (P-384 interim).",
                    algorithm=suite.name,
                    profile_rule="CNSA 2.0",
                )
            )
        else:
            findings.append(
                PostureFinding(
                    finding_id="CNSA2-SUITE-COMPLIANT",
                    severity="INFO",
                    category=category,
                    file_path=location,
                    title=f"Suite {suite.name} ({sid_hex}) meets CNSA 2.0 parameter levels",
                    detail=f"Uses {suite.pq_kem} and {suite.pq_sig}.",
                    recommendation="No action required.",
                    algorithm=suite.name,
                    profile_rule="CNSA 2.0",
                )
            )
    elif profile == "eu-nis2":
        if not suite.is_hybrid:
            findings.append(
                PostureFinding(
                    finding_id="NIS2-PURE-PQ-NOTE",
                    severity="LOW",
                    category=category,
                    file_path=location,
                    title=f"Pure-PQ suite {suite.name} ({sid_hex}) lacks classical hybrid hedge",
                    detail="EU/BSI/ANSSI guidance generally prefers hybrid PQ+classical transitions.",
                    recommendation="Consider hybrid suite 0x0002 or 0x0001 where hybrid defense-in-depth is required.",
                    algorithm=suite.name,
                    profile_rule="EU NIS2",
                )
            )
        else:
            findings.append(
                PostureFinding(
                    finding_id="NIS2-HYBRID-COMPLIANT",
                    severity="INFO",
                    category=category,
                    file_path=location,
                    title=f"Hybrid suite {suite.name} ({sid_hex}) aligns with EU NIS2 PQC transition",
                    detail=f"Combines {suite.pq_kem}+{suite.classical_kem} and {suite.pq_sig}+{suite.classical_sig}.",
                    recommendation="Maintain crypto-agility and monitor lattice cryptanalysis updates.",
                    algorithm=suite.name,
                    profile_rule="EU NIS2",
                )
            )
    else:  # ncsc-uk
        findings.append(
            PostureFinding(
                finding_id="NCSC-PQ-READY",
                severity="INFO",
                category=category,
                file_path=location,
                title=f"PQ-capable suite {suite.name} ({sid_hex}) ready for NCSC 2028/2031/2035 milestones",
                detail=f"Uses {suite.pq_kem} and {suite.pq_sig}.",
                recommendation="Ensure cryptographic inventory and key-rotation procedures remain tested.",
                algorithm=suite.name,
                profile_rule="NCSC UK",
            )
        )


def _scan_envelope_bytes(
    raw: bytes,
    *,
    location: str,
    profile: str,
    max_file_bytes: int,
    findings: list[PostureFinding],
    assets: list[CryptoAsset],
) -> None:
    if len(raw) < 8:
        findings.append(
            PostureFinding(
                finding_id="PQENV-MALFORMED-ENVELOPE",
                severity="MEDIUM",
                category="envelope",
                file_path=location,
                title="Truncated or malformed pqenv envelope file",
                detail=f"Envelope length is {len(raw)} bytes, below minimum header size.",
                recommendation="Verify file integrity and reject corrupted artifacts before processing.",
            )
        )
        return

    magic = raw[:6]
    if magic == b"PQEV1\x00":
        try:
            info = inspect_envelope(raw, max_bytes=max_file_bytes)
            suite = info.suite
        except EnvelopeFormatError as exc:
            findings.append(
                PostureFinding(
                    finding_id="PQENV-INVALID-V1",
                    severity="MEDIUM",
                    category="envelope",
                    file_path=location,
                    title="Invalid PQEV1 envelope framing",
                    detail=str(exc),
                    recommendation="Reject malformed envelope and verify sender/storage integrity.",
                )
            )
            return
    elif magic == b"PQEV2\x00":
        (suite_id_raw,) = struct.unpack(">H", raw[6:8])
        maybe_suite = SUITE_BY_ID.get(suite_id_raw)
        if maybe_suite is None:
            findings.append(
                PostureFinding(
                    finding_id="PQENV-UNKNOWN-SUITE",
                    severity="HIGH",
                    category="envelope",
                    file_path=location,
                    title=f"Unknown suite_id 0x{suite_id_raw:04x} in PQEV2 envelope",
                    detail="Envelope references an unregistered suite identifier.",
                    recommendation="Verify suite registry version and reject unapproved suites.",
                )
            )
            return
        suite = maybe_suite
    else:
        findings.append(
            PostureFinding(
                finding_id="PQENV-BAD-MAGIC",
                severity="MEDIUM",
                category="envelope",
                file_path=location,
                title="Unrecognized magic header in envelope file",
                detail=f"Expected PQEV1\\x00 or PQEV2\\x00, got {magic!r}.",
                recommendation="Confirm file format before admitting to processing pipeline.",
            )
        )
        return

    _assess_suite_against_profile(
        suite, profile=profile, location=location, category="envelope", findings=findings
    )
    idx = len(assets)
    assets.append(
        CryptoAsset(
            bom_ref=_make_bom_ref("env-kem", location, suite.pq_kem, idx),
            name=f"{suite.pq_kem}" + (f"+{suite.classical_kem}" if suite.classical_kem else ""),
            asset_type="algorithm",
            algorithm=suite.name,
            location=location,
            primitive="kem",
            parameter_set=suite.pq_kem,
            nist_quantum_security_level=5 if "1024" in suite.pq_kem else 3,
            quantum_safe=True,
            hybrid=suite.is_hybrid,
            extra_properties={"suiteId": f"0x{int(suite.suite_id):04x}", "aead": suite.aead},
        )
    )


def _assess_classical_pubkey(
    pub: Any,
    *,
    profile: str,
    location: str,
    category: str,
    findings: list[PostureFinding],
    assets: list[CryptoAsset],
    source_desc: str,
) -> None:
    idx = len(assets)
    if isinstance(pub, rsa.RSAPublicKey):
        bits = pub.key_size
        alg = f"RSA-{bits}"
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("key-rsa", location, alg, idx),
                name=alg,
                asset_type="algorithm",
                algorithm=alg,
                location=location,
                primitive="pke",
                parameter_set=str(bits),
                classical_security_level=128 if bits >= 3072 else (112 if bits >= 2048 else 80),
                nist_quantum_security_level=0,
                quantum_safe=False,
                hybrid=False,
            )
        )
        if bits < 2048:
            findings.append(
                PostureFinding(
                    finding_id="CRYPTO-RSA-LT2048",
                    severity="CRITICAL",
                    category=category,
                    file_path=location,
                    title=f"Weak {alg} key in {source_desc}",
                    detail=f"RSA key size {bits} bits is below 2048-bit minimum.",
                    recommendation="Replace immediately with ML-KEM/ML-DSA hybrid (or RSA >= 3072 interim only).",
                    algorithm=alg,
                    profile_rule=profile,
                )
            )
        elif bits < 3072:
            findings.append(
                PostureFinding(
                    finding_id="CRYPTO-RSA-LT3072",
                    severity="HIGH",
                    category=category,
                    file_path=location,
                    title=f"Non-compliant {alg} key (< 3072 bits) in {source_desc}",
                    detail=(
                        f"{alg} fails NSA PP-26-4956 / CNSA 2.0 3072-bit interim minimum "
                        "(RSA-2048 marked last-resort only) and has no PQ resistance."
                    ),
                    recommendation="Migrate to PQ/hybrid (ML-KEM-1024 + P-384 / ML-DSA-87) or interim >= 3072.",
                    algorithm=alg,
                    profile_rule=profile,
                )
            )
        else:
            sev = "HIGH" if profile == "cnsa-2.0" else "MEDIUM"
            findings.append(
                PostureFinding(
                    finding_id="CRYPTO-RSA-CLASSICAL-ONLY",
                    severity=sev,
                    category=category,
                    file_path=location,
                    title=f"Classical-only {alg} key in {source_desc}",
                    detail=f"{alg} is interim-acceptable under some profiles but vulnerable to CRQC.",
                    recommendation="Plan migration to ML-KEM / ML-DSA or hybrid schemes.",
                    algorithm=alg,
                    profile_rule=profile,
                )
            )
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        curve = pub.curve.name
        bits = pub.curve.key_size
        alg = f"EC-{curve}"
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("key-ec", location, alg, idx),
                name=alg,
                asset_type="algorithm",
                algorithm=alg,
                location=location,
                primitive="signature",
                parameter_set=curve,
                classical_security_level=bits // 2,
                nist_quantum_security_level=0,
                quantum_safe=False,
            )
        )
        if bits < 384:
            sev = "HIGH" if profile in {"nsa-pp-26-4956", "cnsa-2.0"} else "MEDIUM"
            findings.append(
                PostureFinding(
                    finding_id="PP26-ECC-LT384",
                    severity=sev,
                    category=category,
                    file_path=location,
                    title=f"Standalone <384-bit ECC ({curve}) in {source_desc}",
                    detail=(
                        f"NSA PP-26-4956 explicitly flags ECC other than P-384/P-521; "
                        f"standalone {curve} is vulnerable to both quantum and potential 256-bit ECC risks."
                    ),
                    recommendation="Upgrade to P-384/P-521 interim or hybrid ML-DSA + ECDSA-P384.",
                    algorithm=alg,
                    profile_rule=profile,
                )
            )
        else:
            sev = "MEDIUM" if profile in {"nsa-pp-26-4956", "cnsa-2.0"} else "LOW"
            findings.append(
                PostureFinding(
                    finding_id="CRYPTO-ECC-CLASSICAL-INTERIM",
                    severity=sev,
                    category=category,
                    file_path=location,
                    title=f"Classical-only ECC ({curve}) interim key in {source_desc}",
                    detail=f"{curve} meets P-384+ interim classical floor but lacks PQ resistance.",
                    recommendation="Transition to ML-DSA-87 / ML-KEM-1024 or hybrid suite.",
                    algorithm=alg,
                    profile_rule=profile,
                )
            )
    elif isinstance(pub, (ed25519.Ed25519PublicKey, x25519.X25519PublicKey)):
        alg = "Ed25519" if isinstance(pub, ed25519.Ed25519PublicKey) else "X25519"
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("key-25519", location, alg, idx),
                name=alg,
                asset_type="algorithm",
                algorithm=alg,
                location=location,
                primitive="signature" if alg == "Ed25519" else "key-agree",
                classical_security_level=128,
                nist_quantum_security_level=0,
                quantum_safe=False,
            )
        )
        sev = "HIGH" if profile in {"nsa-pp-26-4956", "cnsa-2.0"} else "MEDIUM"
        findings.append(
            PostureFinding(
                finding_id="PP26-STANDALONE-25519",
                severity=sev,
                category=category,
                file_path=location,
                title=f"Standalone {alg} key in {source_desc}",
                detail=(
                    f"Standalone {alg} is non-approved under NSA PP-26-4956 (excludes EdDSA and "
                    "standalone 256-bit ECC) and lacks PQ resistance."
                ),
                recommendation="Pair X25519 with ML-KEM (X25519MLKEM768) or migrate to ML-DSA / P-384.",
                algorithm=alg,
                profile_rule=profile,
            )
        )
    elif isinstance(pub, (ed448.Ed448PublicKey, x448.X448PublicKey)):
        alg = "Ed448" if isinstance(pub, ed448.Ed448PublicKey) else "X448"
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("key-448", location, alg, idx),
                name=alg,
                asset_type="algorithm",
                algorithm=alg,
                location=location,
                primitive="signature" if alg == "Ed448" else "key-agree",
                classical_security_level=224,
                nist_quantum_security_level=0,
                quantum_safe=False,
            )
        )
        sev = "HIGH" if profile in {"nsa-pp-26-4956", "cnsa-2.0"} else "MEDIUM"
        findings.append(
            PostureFinding(
                finding_id="CRYPTO-448-CLASSICAL",
                severity=sev,
                category=category,
                file_path=location,
                title=f"Standalone classical {alg} key in {source_desc}",
                detail=f"{alg} is classical-only (and EdDSA is excluded under PP-26-4956).",
                recommendation="Use hybrid PQ+classical or ML-KEM-1024/ML-DSA-87.",
                algorithm=alg,
                profile_rule=profile,
            )
        )
    elif isinstance(pub, dh.DHPublicKey):
        alg = "DH"
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("key-dh", location, alg, idx),
                name=alg,
                asset_type="algorithm",
                algorithm=alg,
                location=location,
                primitive="key-agree",
                nist_quantum_security_level=0,
                quantum_safe=False,
            )
        )
        findings.append(
            PostureFinding(
                finding_id="CRYPTO-DH-DEPRECATED",
                severity="HIGH",
                category=category,
                file_path=location,
                title=f"Finite-field DH key in {source_desc}",
                detail="Classical DH groups are flagged under NSA PP-26-4956 and lack PQ resistance.",
                recommendation="Replace DH with ML-KEM or X25519MLKEM768.",
                algorithm=alg,
                profile_rule=profile,
            )
        )
    elif (dsa_types := _dsa_public_key_types()) and isinstance(pub, dsa_types):
        alg = f"DSA-{pub.key_size}"
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("key-dsa", location, alg, idx),
                name=alg,
                asset_type="algorithm",
                algorithm=alg,
                location=location,
                primitive="signature",
                parameter_set=str(pub.key_size),
                nist_quantum_security_level=0,
                quantum_safe=False,
            )
        )
        findings.append(
            PostureFinding(
                finding_id="CRYPTO-DSA-DEPRECATED",
                severity="CRITICAL",
                category=category,
                file_path=location,
                title=f"Deprecated {alg} key in {source_desc}",
                detail="DSA is explicitly disallowed by NSA PP-26-4956 and FIPS 186-5.",
                recommendation="Decommission DSA and replace with ML-DSA or hybrid ML-DSA+P-384.",
                algorithm=alg,
                profile_rule=profile,
            )
        )


def _assess_x509_cert(
    cert: x509.Certificate,
    *,
    profile: str,
    location: str,
    findings: list[PostureFinding],
    assets: list[CryptoAsset],
) -> None:
    now = datetime.now(UTC)
    # cryptography parses certificate fields lazily, so a certificate that
    # loads can still raise (ValueError / KeyError / TypeError / DuplicateExtension
    # ...) when a field is first read. Read every field the assessment needs up
    # front, before mutating findings/assets, and report an honest finding instead
    # of letting one malformed file abort the whole scan.
    try:
        subject = cert.subject.rfc4514_string()
        issuer = cert.issuer.rfc4514_string()
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        nvb = not_before.isoformat()
        nva = not_after.isoformat()
        sig_oid_name = str(cert.signature_algorithm_oid._name)
        sig_oid_dotted = cert.signature_algorithm_oid.dotted_string
    except Exception as exc:
        findings.append(
            PostureFinding(
                finding_id="X509-UNPARSEABLE",
                severity="MEDIUM",
                category="certificate",
                file_path=location,
                title="Malformed X.509 certificate (field parsing failed)",
                detail=(
                    f"Certificate loaded but a required field failed to parse ({type(exc).__name__}); "
                    "its subject, validity and key are reported as unknown."
                ),
                recommendation="Inspect or replace the certificate with OpenSSL/ASN.1 tooling.",
            )
        )
        return

    assets.append(
        CryptoAsset(
            bom_ref=_make_bom_ref("cert", location, subject or "x509", len(assets)),
            name=f"X.509 Certificate ({subject or 'unknown'})",
            asset_type="certificate",
            algorithm=sig_oid_name,
            location=location,
            oid=sig_oid_dotted,
            quantum_safe=False,
            extra_properties={
                "subjectName": subject,
                "issuerName": issuer,
                "notValidBefore": nvb,
                "notValidAfter": nva,
            },
        )
    )

    if not_after < now:
        findings.append(
            PostureFinding(
                finding_id="X509-EXPIRED",
                severity="HIGH",
                category="certificate",
                file_path=location,
                title=f"Expired X.509 certificate ({subject})",
                detail=f"Certificate expired at {nva}.",
                recommendation="Renew certificate with compliant PQ/hybrid or P-384+ interim key.",
            )
        )
    elif not_before > now:
        findings.append(
            PostureFinding(
                finding_id="X509-NOT-YET-VALID",
                severity="MEDIUM",
                category="certificate",
                file_path=location,
                title=f"X.509 certificate not yet valid ({subject})",
                detail=f"Certificate notBefore is {nvb}.",
                recommendation="Verify system clock and certificate provisioning window.",
            )
        )

    try:
        sig_hash = cert.signature_hash_algorithm
    except Exception:
        sig_hash = None
    if isinstance(sig_hash, (hashes.MD5, hashes.SHA1)):
        hname = sig_hash.name.upper()
        findings.append(
            PostureFinding(
                finding_id="X509-WEAK-SIG-HASH",
                severity="CRITICAL",
                category="certificate",
                file_path=location,
                title=f"Certificate uses broken signature hash {hname}",
                detail=f"X.509 signature algorithm {sig_oid_name} relies on {hname}.",
                recommendation="Re-issue certificate using SHA-384/SHA-256 or ML-DSA.",
                algorithm=hname,
            )
        )

    try:
        pub = cert.public_key()
    except Exception as exc:
        findings.append(
            PostureFinding(
                finding_id="X509-UNSUPPORTED-KEY",
                severity="INFO",
                category="certificate",
                file_path=location,
                title="Unparsed certificate public key",
                detail=f"Could not inspect public key object: {exc}",
                recommendation="Inspect certificate manually with OpenSSL/ASN.1 tooling.",
            )
        )
        return

    _assess_classical_pubkey(
        pub,
        profile=profile,
        location=location,
        category="certificate",
        findings=findings,
        assets=assets,
        source_desc=f"X.509 certificate ({subject})",
    )


def _scan_pem_or_cert_bytes(
    raw: bytes,
    *,
    profile: str,
    location: str,
    findings: list[PostureFinding],
    assets: list[CryptoAsset],
    max_lines: int = 1_000_000,
    max_private_key_parses: int = MAX_PRIVATE_KEY_PARSES_PER_FILE,
) -> None:
    blocks, truncated = _iter_pem_blocks(raw, max_lines)
    if truncated:
        findings.append(
            PostureFinding(
                finding_id="SCAN-TRUNCATED-LINE-CAP",
                severity="INFO",
                category="scanner",
                file_path=location,
                title="PEM scan truncated at per-file line cap",
                detail=f"Processing stopped at max_lines={max_lines}; later blocks were not inspected.",
                recommendation="Split large PEM bundles or raise the scanner line cap deliberately.",
            )
        )
    if not blocks:
        # Attempt DER certificate fallback for .crt / .cer
        try:
            cert = x509.load_der_x509_certificate(raw)
        except Exception:
            return
        try:
            _assess_x509_cert(cert, profile=profile, location=location, findings=findings, assets=assets)
        except Exception as exc:
            findings.append(_pem_block_error_finding(location, "DER CERTIFICATE", exc))
        return

    key_parses = 0
    keys_not_parsed = 0
    for label, inner_lines in blocks:
        # Reconstruct the block (legacy Proc-Type/DEK-Info header lines included)
        # so cryptography's traditional-OpenSSL parser and the DES check see them.
        block_bytes = (
            f"-----BEGIN {label}-----\n"
            + "\n".join(inner_lines)
            + f"\n-----END {label}-----\n"
        ).encode("ascii", errors="replace")
        # Per-block containment. cryptography raises more than ValueError /
        # TypeError on hostile input (KeyError, DuplicateExtension, InvalidVersion,
        # UnsupportedAlgorithm, ...); one bad block must not abort the file or scan.
        try:
            if "PRIVATE KEY" in label and not _private_key_block_marked_encrypted(label, inner_lines):
                if key_parses >= max_private_key_parses or len(block_bytes) > MAX_PRIVATE_KEY_PEM_BYTES:
                    keys_not_parsed += 1
                    continue
                key_parses += 1
            _scan_one_pem_block(
                label,
                block_bytes,
                profile=profile,
                location=location,
                findings=findings,
                assets=assets,
            )
        except Exception as exc:
            findings.append(_pem_block_error_finding(location, label, exc))

    if keys_not_parsed:
        findings.append(
            PostureFinding(
                finding_id="SCAN-TRUNCATED-KEY-CAP",
                severity="INFO",
                category="scanner",
                file_path=location,
                title="Private-key blocks not parsed (per-file CPU cap)",
                detail=(
                    f"{keys_not_parsed} private-key PEM block(s) not marked as encrypted were not parsed: "
                    f"at most {max_private_key_parses} private-key parses per file and at most "
                    f"{MAX_PRIVATE_KEY_PEM_BYTES} bytes per block, because key validation on load is CPU-heavy "
                    "(~0.2 s per RSA-2048, ~1.5 s per RSA-4096 on the reference host). Their encryption "
                    "status, algorithm and key strength are UNVERIFIED."
                ),
                recommendation="Review the remaining key blocks manually or split the bundle into one key per file.",
            )
        )


def _private_key_block_marked_encrypted(label: str, inner_lines: list[str]) -> bool:
    """PKCS#8 'ENCRYPTED PRIVATE KEY' label or legacy 'Proc-Type: 4,ENCRYPTED' header.

    Loading such a block without a password fails before any key validation
    (TypeError / ValueError, cheap), so these blocks do not count against the
    private-key parse cap; they are still classified as encrypted as before.
    """
    if label.startswith("ENCRYPTED"):
        return True
    for line in inner_lines[:4]:
        if line.startswith("Proc-Type:") and "ENCRYPTED" in line.upper():
            return True
    return False


def _pem_block_error_finding(location: str, label: str, exc: BaseException) -> PostureFinding:
    return PostureFinding(
        finding_id="PEM-BLOCK-UNPARSEABLE",
        severity="MEDIUM",
        category="key" if "KEY" in label else "certificate",
        file_path=location,
        title=f"Malformed PEM/DER block could not be inspected ({label})",
        detail=(
            f"Parsing raised {type(exc).__name__}; the block's algorithm and strength are reported "
            "as unknown and the rest of the file and scan continue."
        ),
        recommendation="Inspect or replace the material with OpenSSL/ASN.1 tooling.",
    )


def _scan_one_pem_block(
    label: str,
    block_bytes: bytes,
    *,
    profile: str,
    location: str,
    findings: list[PostureFinding],
    assets: list[CryptoAsset],
) -> None:
    if label == "CERTIFICATE":
        try:
            cert = x509.load_pem_x509_certificate(block_bytes)
        except Exception as exc:
            findings.append(
                PostureFinding(
                    finding_id="PEM-INVALID-CERT",
                    severity="MEDIUM",
                    category="certificate",
                    file_path=location,
                    title="Malformed PEM certificate block",
                    detail=str(exc),
                    recommendation="Replace corrupted certificate file.",
                )
            )
            return
        _assess_x509_cert(cert, profile=profile, location=location, findings=findings, assets=assets)
    elif "PRIVATE KEY" in label:
        is_unencrypted = False
        loaded_priv: Any = None
        try:
            loaded_priv = serialization.load_pem_private_key(block_bytes, password=None)
            is_unencrypted = True
        except TypeError:
            # Encrypted private key (password required)
            is_unencrypted = False
        except ValueError as exc:
            if b"ENCRYPTED" in block_bytes:
                is_unencrypted = False
            else:
                findings.append(
                    PostureFinding(
                        finding_id="PEM-INVALID-PRIVKEY",
                        severity="MEDIUM",
                        category="key",
                        file_path=location,
                        title=f"Unparsed PEM private key ({label})",
                        detail=str(exc),
                        recommendation="Inspect PEM key material.",
                    )
                )
                return

        if is_unencrypted:
            findings.append(
                PostureFinding(
                    finding_id="PEM-UNENCRYPTED-PRIVATE-KEY",
                    severity="CRITICAL",
                    category="key",
                    file_path=location,
                    title=f"Unencrypted PEM private key ({label})",
                    detail="Private key is stored without passphrase protection on disk.",
                    recommendation="Encrypt key at rest (e.g. PKCS#8 with strong KDF) or move to HSM/vault.",
                )
            )
            assets.append(
                CryptoAsset(
                    bom_ref=_make_bom_ref("privkey", location, label, len(assets)),
                    name=f"Unencrypted PEM Private Key ({label})",
                    asset_type="related-crypto-material",
                    algorithm=label,
                    location=location,
                    extra_properties={"materialType": "private-key", "encrypted": "false"},
                )
            )
        else:
            if b"DES-CBC" in block_bytes or b"DES-EDE3-CBC" in block_bytes:
                findings.append(
                    PostureFinding(
                        finding_id="PEM-WEAK-KEY-ENCRYPTION",
                        severity="HIGH",
                        category="key",
                        file_path=location,
                        title="PEM private key encrypted with legacy DES/3DES-CBC",
                        detail="Legacy OpenSSL PEM encryption uses weak DES/3DES and MD5 KDF.",
                        recommendation="Re-encrypt using PKCS#8 AES-256-GCM / scrypt or Argon2id vault.",
                    )
                )
            assets.append(
                CryptoAsset(
                    bom_ref=_make_bom_ref("privkey", location, label, len(assets)),
                    name=f"Encrypted PEM Private Key ({label})",
                    asset_type="related-crypto-material",
                    algorithm=label,
                    location=location,
                    extra_properties={"materialType": "private-key", "encrypted": "true"},
                )
            )

        if loaded_priv is not None and hasattr(loaded_priv, "public_key"):
            _assess_classical_pubkey(
                loaded_priv.public_key(),
                profile=profile,
                location=location,
                category="key",
                findings=findings,
                assets=assets,
                source_desc=f"PEM private key ({label})",
            )
    elif "PUBLIC KEY" in label:
        try:
            pub = serialization.load_pem_public_key(block_bytes)
        except Exception:
            return
        _assess_classical_pubkey(
            pub,
            profile=profile,
            location=location,
            category="key",
            findings=findings,
            assets=assets,
            source_desc=f"PEM public key ({label})",
        )

def _scan_jwk_dict(
    jwk: dict[str, Any],
    *,
    profile: str,
    location: str,
    findings: list[PostureFinding],
    assets: list[CryptoAsset],
) -> None:
    kty = str(jwk.get("kty", ""))
    has_private = any(k in jwk for k in ("d", "p", "q", "dp", "dq", "qi", "oth"))
    if has_private or (kty == "oct" and "k" in jwk):
        findings.append(
            PostureFinding(
                finding_id="JWK-PLAINTEXT-PRIVATE-KEY",
                severity="CRITICAL",
                category="key",
                file_path=location,
                title=f"Unencrypted private/secret JWK ({kty})",
                detail="JSON Web Key contains plaintext private or symmetric secret fields (`d`/`p`/`q`/`k`).",
                recommendation="Encrypt private JWK with JWE / KMS / encrypted vault and remove plaintext files.",
                algorithm=kty,
            )
        )

    if kty == "RSA" and isinstance(jwk.get("n"), str):
        bits = _b64url_uint_bits(jwk["n"])
        if bits is not None:
            alg = f"RSA-{bits}"
            assets.append(
                CryptoAsset(
                    bom_ref=_make_bom_ref("jwk-rsa", location, alg, len(assets)),
                    name=f"JWK {alg}",
                    asset_type="algorithm",
                    algorithm=alg,
                    location=location,
                    primitive="pke",
                    parameter_set=str(bits),
                    nist_quantum_security_level=0,
                    quantum_safe=False,
                )
            )
            if bits < 2048:
                sev = "CRITICAL"
            elif bits < 3072:
                sev = "HIGH"
            else:
                sev = "HIGH" if profile == "cnsa-2.0" else "MEDIUM"
            findings.append(
                PostureFinding(
                    finding_id="JWK-RSA-KEY",
                    severity=sev,
                    category="key",
                    file_path=location,
                    title=f"Classical RSA JWK ({alg})",
                    detail=f"RSA JWK ({bits} bits) lacks post-quantum resistance.",
                    recommendation="Migrate to PQ/hybrid keys (ML-DSA / ML-KEM).",
                    algorithm=alg,
                    profile_rule=profile,
                )
            )
    elif kty == "EC":
        crv = str(jwk.get("crv", "unknown"))
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("jwk-ec", location, crv, len(assets)),
                name=f"JWK EC-{crv}",
                asset_type="algorithm",
                algorithm=f"EC-{crv}",
                location=location,
                primitive="signature",
                parameter_set=crv,
                nist_quantum_security_level=0,
                quantum_safe=False,
            )
        )
        if crv in {"P-256", "secp256k1"}:
            sev = "HIGH" if profile in {"nsa-pp-26-4956", "cnsa-2.0"} else "MEDIUM"
            findings.append(
                PostureFinding(
                    finding_id="JWK-ECC-LT384",
                    severity=sev,
                    category="key",
                    file_path=location,
                    title=f"256-bit ECC JWK ({crv})",
                    detail=f"Standalone {crv} is flagged under NSA PP-26-4956 / CNSA 2.0.",
                    recommendation="Upgrade to P-384+ interim or ML-DSA/hybrid keys.",
                    algorithm=f"EC-{crv}",
                    profile_rule=profile,
                )
            )
        elif crv in {"P-384", "P-521"}:
            findings.append(
                PostureFinding(
                    finding_id="JWK-ECC-INTERIM",
                    severity="MEDIUM",
                    category="key",
                    file_path=location,
                    title=f"Classical-only ECC JWK ({crv})",
                    detail=f"{crv} is interim classical only.",
                    recommendation="Plan migration to ML-DSA / ML-KEM.",
                    algorithm=f"EC-{crv}",
                    profile_rule=profile,
                )
            )
    elif kty == "OKP":
        crv = str(jwk.get("crv", "unknown"))
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("jwk-okp", location, crv, len(assets)),
                name=f"JWK {crv}",
                asset_type="algorithm",
                algorithm=crv,
                location=location,
                primitive="signature" if crv.startswith("Ed") else "key-agree",
                nist_quantum_security_level=0,
                quantum_safe=False,
            )
        )
        sev = "HIGH" if profile in {"nsa-pp-26-4956", "cnsa-2.0"} else "MEDIUM"
        findings.append(
            PostureFinding(
                finding_id="JWK-OKP-CLASSICAL",
                severity=sev,
                category="key",
                file_path=location,
                title=f"Classical OKP JWK ({crv})",
                detail=f"Standalone {crv} is not approved under NSA PP-26-4956 / CNSA 2.0.",
                recommendation="Replace with hybrid PQ+classical or ML-DSA/ML-KEM.",
                algorithm=crv,
                profile_rule=profile,
            )
        )


def _vault_meta_name(value: Any) -> str:
    """Extract a KDF/cipher name from vault metadata.

    Both pqenv-vault-v1 and pqenv-vault-v2 carry kdf/cipher as metadata dicts
    with a "name" key; older prototypes used plain strings. Names are reported
    for inventory only — the scanner never treats them as validation authority.
    """
    if isinstance(value, dict):
        name = value.get("name")
        if isinstance(name, str) and name:
            return name.lower()
        return "unknown"
    if isinstance(value, str) and value:
        return value.lower()
    return "unknown"



def _scan_json_bytes(
    raw: bytes,
    *,
    profile: str,
    location: str,
    findings: list[PostureFinding],
    assets: list[CryptoAsset],
) -> None:
    # Content-aware gate: only JSON-object content is parsed.
    # Binary or garbage content under .json/.pqk extensions is skipped silently
    # — binary safety preserved, no findings fabricated from non-JSON bytes.
    if _JSON_OBJECT_HEAD_RE.match(raw) is None:
        return
    try:
        # utf-8-sig: identical to utf-8 for BOM-less input; strips a leading
        # BOM so BOM-prefixed JSON objects parse instead of being skipped.
        text = raw.decode("utf-8-sig")
    except Exception:
        return
    # utf-8-sig only strips a BOM at byte 0, so content with
    # leading whitespace BEFORE the BOM decoded to an embedded U+FEFF that
    # json.loads rejects — the file was silently skipped. Strip the leading run
    # of JSON whitespace and U+FEFF (in any order) before the strict parse.
    # Binary/garbage input still fails the gate, the decode, or the strict
    # json.loads below and is skipped without findings. Form feed / vertical tab
    # are deliberately NOT stripped (json.loads does not treat them as JSON
    # whitespace either, so such input keeps failing the strict parse).
    text = text.lstrip(" \t\r\n\ufeff")
    try:
        data = json.loads(text)
    except Exception:
        return
    if not isinstance(data, dict):
        return

    fmt = data.get("format")
    if fmt == KEY_FORMAT_VERSION:
        kind = str(data.get("kind", "unknown"))
        role = str(data.get("role", "unknown"))
        suite_raw = data.get("suite_id")
        # JSON true/false decode to bool, an int subclass: never a suite id.
        suite = (
            SUITE_BY_ID.get(int(suite_raw))
            if isinstance(suite_raw, int) and not isinstance(suite_raw, bool)
            else None
        )
        key_id = str(data.get("key_id", ""))
        if kind == "private":
            findings.append(
                PostureFinding(
                    finding_id="PQENV-PLAINTEXT-PRIVATE-KEY",
                    severity="CRITICAL",
                    category="key",
                    file_path=location,
                    title=f"Unencrypted pqenv-key-v1 private {role} key file",
                    detail=(
                        "Plaintext pqenv-key-v1 private key file exposes seed_pq and classical "
                        "private scalar directly on disk."
                    ),
                    recommendation="Wrap private keys in an encrypted pqenv-vault-v1 keystore.",
                    algorithm=suite.name if suite else None,
                )
            )
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("pqenv-key", location, key_id or role, len(assets)),
                name=f"pqenv {kind} {role} key" + (f" ({suite.name})" if suite else ""),
                asset_type="related-crypto-material",
                algorithm=suite.name if suite else "unknown",
                location=location,
                quantum_safe=suite is not None,
                hybrid=suite.is_hybrid if suite else False,
                extra_properties={
                    "materialType": "private-key" if kind == "private" else "public-key",
                    "keyId": key_id[:16] if key_id else "unknown",
                },
            )
        )
        if suite is not None:
            _assess_suite_against_profile(
                suite, profile=profile, location=location, category="key", findings=findings
            )
        return

    if fmt in {"pqenv-vault-v1", "pqenv-vault-v2"}:
        # `save_vault` writes pqenv-vault-v2; legacy v1 loads remain
        # supported, so the scanner must recognize BOTH formats
        # (v1-only detection would miss every new vault).
        kdf = _vault_meta_name(data.get("kdf", data.get("kdf_alg")))
        cipher = _vault_meta_name(data.get("cipher", data.get("aead")))
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("pqenv-vault", location, f"{fmt}:{kdf}", len(assets)),
                name=f"{fmt} encrypted keystore",
                asset_type="related-crypto-material",
                algorithm=f"{kdf}/{cipher}",
                location=location,
                quantum_safe=True,
                extra_properties={
                    "materialType": "private-key",
                    "encrypted": "true",
                    "vaultFormat": fmt,
                },
            )
        )
        findings.append(
            PostureFinding(
                finding_id="PQENV-VAULT-ENCRYPTED",
                severity="INFO",
                category="key",
                file_path=location,
                title=f"Encrypted {fmt} keystore detected",
                detail=f"Encrypted key container (format={fmt}, kdf={kdf}, cipher={cipher}).",
                recommendation="Ensure passphrase entropy and vault permissions remain restricted.",
                algorithm=f"{kdf}/{cipher}",
            )
        )
        return

    if fmt in {POLICY_FORMAT_VERSION, "pqenv-signed-policy-v1", "pqenv-signed-policy-v2"}:
        # The signer writes pqenv-signed-policy-v2 bundles (route-bound);
        # legacy v1 bundles are rejected by the loader but still recognized here
        # for inventory honesty. Both nest the policy object under "policy".
        raw_policy = data.get("policy")
        policy_obj: dict[str, Any] = (
            raw_policy
            if fmt in {"pqenv-signed-policy-v1", "pqenv-signed-policy-v2"}
            and isinstance(raw_policy, dict)
            else data
        )
        if fmt == POLICY_FORMAT_VERSION:
            findings.append(
                PostureFinding(
                    finding_id="PQENV-UNSIGNED-POLICY",
                    severity="LOW",
                    category="policy",
                    file_path=location,
                    title="Unsigned pqenv-policy-v1 policy file",
                    detail="Policy JSON has no embedded signature authenticating epoch transitions.",
                    recommendation="Sign policies with pqenv-signed-policy-v2 for untrusted distribution.",
                )
            )
        allowed = policy_obj.get("allowed_suites", [])
        if isinstance(allowed, list):
            for item in allowed:
                if isinstance(item, int) and not isinstance(item, bool) and item in SUITE_BY_ID:
                    _assess_suite_against_profile(
                        SUITE_BY_ID[item],
                        profile=profile,
                        location=location,
                        category="policy",
                        findings=findings,
                    )
        return

    if "kty" in data:
        _scan_jwk_dict(data, profile=profile, location=location, findings=findings, assets=assets)
    elif isinstance(data.get("keys"), list):
        for item in data["keys"]:
            if isinstance(item, dict) and "kty" in item:
                _scan_jwk_dict(item, profile=profile, location=location, findings=findings, assets=assets)


def _scan_config_bytes(
    raw: bytes,
    *,
    profile: str,
    location: str,
    findings: list[PostureFinding],
    assets: list[CryptoAsset],
    max_lines: int = 1_000_000,
    family: str = "nginx",
) -> None:
    """Line-based config scan: comments stripped per family, linear patterns only.

    Covers nginx-style 'TLSv1.x', Caddy 'tls1.x', space syntax ('TLS 1.2',
    'SSL 3.0') and classic 'SSLv2/SSLv3' forms on active (non-comment) lines.
    """
    text = raw.decode("utf-8", errors="replace")
    active_lines: list[str] = []
    truncated = False
    # Split on LF only (CRLF tolerated). str.splitlines() also splits on
    # a lone CR, U+0085, U+2028 ..., which none of the supported config formats
    # treat as a line break, so '# old:\rssl_protocols SSLv3;' turned a comment
    # into an active line (CRITICAL false positive).
    raw_lines = text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
    for idx, raw_line in enumerate(raw_lines):
        if idx >= max_lines:
            truncated = True
            break
        if raw_line.endswith("\r"):
            raw_line = raw_line[:-1]
        line = _strip_comment(raw_line, family)
        if family == "yaml":
            line = _clean_yaml_null_values(line)
        active_lines.append(line)
    if truncated:
        findings.append(
            PostureFinding(
                finding_id="SCAN-TRUNCATED-LINE-CAP",
                severity="INFO",
                category="scanner",
                file_path=location,
                title="Config scan truncated at per-file line cap",
                detail=f"Processing stopped at max_lines={max_lines}; later lines were not inspected.",
                recommendation="Split very large config files or raise the scanner line cap deliberately.",
            )
        )

    # 1. TLS protocol directives (all supported syntaxes, active lines only)
    seen_protos: set[str] = set()
    detected: dict[str, str] = {}  # canonical -> first-seen surface token
    for line in active_lines:
        for m in _PROTOCOL_TOKEN_RE.finditer(line):
            if _is_negated_at(line, m.start(1)):
                # Apache 'SSLProtocol all -SSLv3 -TLSv1' DISABLES these.
                continue
            canon = _canon_protocol(m.group(1))
            if canon is None or canon in seen_protos:
                continue
            seen_protos.add(canon)
            detected[canon] = m.group(1)
    has_tls13 = "TLSV1.3" in seen_protos
    for canon in sorted(detected):
        proto = detected[canon]
        if canon in _DEGRADED_PROTOCOLS:
            finding_id = "CFG-DEPRECATED-TLS"
            severity = "CRITICAL"
            title = f"Deprecated protocol {proto} enabled in config"
            detail = f"{proto} is cryptographically obsolete."
        elif canon == "TLSV1.2" and has_tls13:
            # Dual-stack classification: TLS 1.3 is enabled, so this is
            # not 'classical-only'; the residual risk is downgrade to TLS 1.2.
            finding_id = "CFG-TLS12-DUAL-STACK"
            severity = "MEDIUM"
            title = f"TLS 1.2 enabled alongside TLS 1.3 ({proto}); classical-only downgrade remains possible"
            detail=(
                "TLS 1.3 is also enabled, but TLS 1.2 remains available: TLS 1.2-only clients get "
                "classical-only key exchange (TLS 1.2 has no standardized PQ hybrid group such as "
                "X25519MLKEM768). RFC 8446 §4.1.3 downgrade protection limits forced downgrade of "
                "TLS 1.3-capable peers that check it."
            )
        elif canon == "TLSV1.2":
            finding_id = "CFG-TLS12-CLASSICAL"
            severity = "HIGH"
            title = f"Classical-only protocol {proto} enabled in config"
            detail="TLS 1.2 lacks standardized PQ hybrid key exchange (X25519MLKEM768) and enables downgrade."
        else:
            continue  # TLSV1.3: modern, no finding
        findings.append(
            PostureFinding(
                finding_id=finding_id,
                severity=severity,
                category="config",
                file_path=location,
                title=title,
                detail=detail,
                recommendation="Restrict transport to TLS 1.3 with hybrid PQ groups (X25519MLKEM768).",
                algorithm=proto,
                profile_rule=profile,
            )
        )
        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref("cfg-proto", location, proto, len(assets)),
                name=f"TLS Protocol {proto}",
                asset_type="protocol",
                algorithm=proto,
                location=location,
                quantum_safe=False,
                extra_properties={"protocolType": "tls", "protocolVersion": proto},
            )
        )

    # 2. Weak ciphers — bounded per-distinct-token reporting (replaces the
    #    old first-match-per-file break so a file enabling both RC4 and MD5
    #    surfaces BOTH). Every DISTINCT active token is
    #    reported once per file (deduplicated by upper-cased token, first-seen
    #    order); repeated occurrences never create duplicate findings. The
    #    distinct set is bounded by construction (finite literal alternation:
    #    at most 10 distinct values today) and capped at
    #    MAX_WEAK_CIPHER_TOKENS_PER_FILE; exceeding the cap emits an honest
    #    truncation finding. Real comments are already stripped, so comment
    #    tokens remain ignored. Linear: finditer over each line is O(line).
    weak_tokens: dict[str, None] = {}  # upper-cased token -> first-seen order
    for line in active_lines:
        for weak_match in _WEAK_CIPHER_TOKEN_RE.finditer(line):
            if _weak_token_inactive(line, weak_match, family):
                continue  # negated / path / shell keyword / YAML null
            tok = weak_match.group(1).upper()
            if tok not in weak_tokens:
                weak_tokens[tok] = None
    weak_truncated = len(weak_tokens) > MAX_WEAK_CIPHER_TOKENS_PER_FILE
    for tok in list(weak_tokens)[:MAX_WEAK_CIPHER_TOKENS_PER_FILE]:
        findings.append(
            PostureFinding(
                finding_id="CFG-WEAK-CIPHER",
                severity="CRITICAL",
                category="config",
                file_path=location,
                title=f"Weak/broken cipher token {tok} configured",
                detail=f"Configuration references broken cipher/primitive token {tok!r}.",
                recommendation="Remove weak ciphers and enforce TLS 1.3 AEAD suites (AES-256-GCM / ChaCha20-Poly1305).",
                algorithm=tok,
            )
        )
    if weak_truncated:
        findings.append(
            PostureFinding(
                finding_id="CFG-WEAK-CIPHER-TRUNCATED",
                severity="INFO",
                category="scanner",
                file_path=location,
                title="Weak-cipher token reporting truncated at per-file cap",
                detail=(
                    f"More than {MAX_WEAK_CIPHER_TOKENS_PER_FILE} distinct weak cipher "
                    "tokens are active in this file; only the first "
                    f"{MAX_WEAK_CIPHER_TOKENS_PER_FILE} are reported individually."
                ),
                recommendation="Remove all weak tokens; split the config or raise the scanner cap deliberately.",
            )
        )

    for line in active_lines:
        tok = _find_cbc_or_static_rsa_token(line)
        if tok is not None:
            findings.append(
                PostureFinding(
                    finding_id="CFG-CBC-OR-STATIC-RSA",
                    severity="HIGH",
                    category="config",
                    file_path=location,
                    title=f"CBC or static-RSA cipher reference ({tok})",
                    detail="CBC suites are padding-oracle prone and static RSA lacks forward secrecy.",
                    recommendation="Remove CBC and TLS_RSA_* suites; use TLS 1.3 AEAD + ECDHE/ML-KEM.",
                    algorithm=tok,
                )
            )
            break

    # 3. 0-RTT early data HNDL/forward-secrecy risk
    if any(_EARLY_DATA_LINE_RE.search(line) for line in active_lines):
        findings.append(
            PostureFinding(
                finding_id="CFG-TLS-0RTT-EARLY-DATA",
                severity="HIGH",
                category="config",
                file_path=location,
                title="TLS 1.3 0-RTT early data enabled",
                detail=(
                    "0-RTT early data relies on PSK keys without a fresh hybrid asymmetric exchange, "
                    "lacks forward secrecy, and is replayable across connections (RFC 9846 §§2.3, 8.1)."
                ),
                recommendation="Disable ssl_early_data / 0-RTT for sensitive or non-idempotent traffic.",
                algorithm="TLSv1.3-0RTT",
                profile_rule=profile,
            )
        )

    # 4. TLS key-exchange groups check (active lines only: comment-only PQ
    #    mentions neither suppress the HIGH missing-group finding nor emit the
    #    INFO configured finding)
    pq_groups: dict[str, str] = {}  # upper-cased -> first-seen surface form
    has_groups_directive = False
    # Generic 'groups'/'curves' keys count only when they list TLS group
    # names, on the same line or (YAML) in the following block-sequence items.
    pending_generic_indent: int | None = None
    for line in active_lines:
        body = line.lstrip(" \t")
        indent = len(line) - len(body)
        if pending_generic_indent is not None and body.strip():
            if indent > pending_generic_indent or (
                indent == pending_generic_indent and body.startswith("-")
            ):
                if _lists_tls_group(body):
                    has_groups_directive = True
                    pending_generic_indent = None
            else:
                pending_generic_indent = None
        directive = _groups_directive(line)
        if directive is not None:
            kind, rest = directive
            if kind == "specific" or _lists_tls_group(rest):
                has_groups_directive = True
            elif family == "yaml" and rest.strip() in {"", ":"}:
                pending_generic_indent = indent
        for grp_match in _PQ_TLS_GROUP_TOKEN_RE.finditer(line):
            pq_groups.setdefault(grp_match.group(1).upper(), grp_match.group(1))
    if pq_groups:
        names = sorted(pq_groups.values())
        for grp in names:
            is_hybrid_grp = "X25519" in grp.upper() or "P256" in grp.upper() or "P384" in grp.upper()
            assets.append(
                CryptoAsset(
                    bom_ref=_make_bom_ref("cfg-group", location, grp, len(assets)),
                    name=f"TLS KEM Group {grp}",
                    asset_type="algorithm",
                    algorithm=grp,
                    location=location,
                    primitive="kem",
                    quantum_safe=True,
                    hybrid=is_hybrid_grp,
                )
            )
        findings.append(
            PostureFinding(
                finding_id="CFG-PQ-GROUP-CONFIGURED",
                severity="INFO",
                category="config",
                file_path=location,
                title=f"PQ/hybrid TLS group configured: {', '.join(names)}",
                detail="Verify actual wire negotiation per hop (terminator->origin included; C9846 §9.3).",
                recommendation="Audit upstream hops and session resumption (avoid psk_ke without key_share).",
                algorithm=", ".join(names),
                profile_rule=profile,
            )
        )
    elif has_groups_directive:
        findings.append(
            PostureFinding(
                finding_id="CFG-MISSING-PQ-TLS-GROUP",
                severity="HIGH",
                category="config",
                file_path=location,
                title="TLS groups/curves configured without X25519MLKEM768 or PQ hybrid group",
                detail=(
                    "Explicit TLS group/curve directive does not include X25519MLKEM768 or "
                    "another hybrid PQ group, leaving key exchange vulnerable to HNDL."
                ),
                recommendation="Add X25519MLKEM768 (and/or SecP384r1MLKEM1024) to TLS groups.",
                profile_rule=profile,
            )
        )


def _lstat_identity(path: Path) -> tuple[int, int] | None:
    """Filesystem identity (device, inode/file-index) of a path, or None if
    unstatable or if the filesystem reports no inode number (st_ino == 0)."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return _identity_from_stat(st)


def _is_reparse_point(path: Path) -> bool:
    """True for symlinks and Windows reparse points (junctions etc.).

    Fail-closed: unstatable entries are treated as reparse points and skipped.
    Windows junctions are reparse points but NOT symlinks (os.path.islink()
    returns False), which is why the previous is_symlink()-only filter let
    os.walk descend into them. The walk itself now
    uses _entry_status(), which reports unstatable entries separately.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return _stat_is_link_or_reparse(st)


def _entry_status(path: Path) -> tuple[str, tuple[int, int] | None]:
    """One lstat per walked entry: ('ok' | 'reparse' | 'unstatable', identity)."""
    try:
        st = os.lstat(path)
    except OSError:
        return "unstatable", None
    if _stat_is_link_or_reparse(st):
        return "reparse", None
    return "ok", _identity_from_stat(st)


def _iter_target_files(
    target_path: Path,
    *,
    findings: list[PostureFinding],
    identities: dict[str, tuple[int, int]] | None = None,
) -> list[Path]:
    """Collect scan targets, skipping reparse points and duplicate identities.

    Directories and files are deduplicated by (st_dev, st_ino) identity so the
    same physical object is never scanned twice even if reached via multiple
    paths (junction loops, bind mounts, hard links). Entries without an inode
    number (st_ino == 0) are never deduplicated. Walk-time identities
    are recorded in `identities` (str(path) -> identity) so the read can refuse
    a file that was swapped after the walk. Unlistable directories are reported
    as SCAN-WALK-ERROR and unstatable entries as SCAN-SKIPPED-UNSTATABLE instead
    of being dropped silently or mislabelled as reparse points.
    """
    if target_path.is_file():
        if identities is not None:
            ident = _lstat_identity(target_path)
            if ident is not None:
                identities[str(target_path)] = ident
        return [target_path]
    if not target_path.is_dir():
        return []
    collected: list[Path] = []
    seen_dirs: set[tuple[int, int]] = set()
    seen_files: set[tuple[int, int]] = set()
    root_ident = _lstat_identity(target_path)
    if root_ident is not None:
        seen_dirs.add(root_ident)

    def note_skip(path: Path, kind: str) -> None:
        findings.append(
            PostureFinding(
                finding_id="SCAN-SKIPPED-REPARSE-POINT",
                severity="INFO",
                category="scanner",
                file_path=str(path),
                title=f"Skipped {kind} reparse point during recursive walk",
                detail=(
                    "Windows junctions/symlinks and other reparse points are not followed: "
                    "they can escape the scan root or create walk loops."
                ),
                recommendation="Scan the resolved real path explicitly if it is in scope.",
            )
        )

    def note_unstatable(path: Path, kind: str) -> None:
        findings.append(
            PostureFinding(
                finding_id="SCAN-SKIPPED-UNSTATABLE",
                severity="INFO",
                category="scanner",
                file_path=str(path),
                title=f"Skipped {kind} whose metadata could not be read",
                detail=(
                    "lstat() failed for this entry (removed during the walk, access denied, or a "
                    "name the OS cannot address such as a trailing dot/space); it was not inspected."
                ),
                recommendation="Check permissions and file names; rescan if the entry is in scope.",
            )
        )

    def on_walk_error(exc: OSError) -> None:
        findings.append(
            PostureFinding(
                finding_id="SCAN-WALK-ERROR",
                severity="INFO",
                category="scanner",
                file_path=str(exc.filename) if exc.filename is not None else str(target_path),
                title="Directory could not be listed during recursive walk",
                detail=(
                    f"Listing failed ({type(exc).__name__}"
                    + (f", errno {exc.errno}" if exc.errno is not None else "")
                    + "); files below it were NOT inspected."
                ),
                recommendation="Grant read/list access or scan that directory separately.",
            )
        )

    for root, dirs, files in os.walk(target_path, followlinks=False, onerror=on_walk_error):
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            if d in SKIP_DIRS:
                continue
            dpath = Path(root) / d
            status, ident = _entry_status(dpath)
            if status == "unstatable":
                note_unstatable(dpath, "directory")
                continue
            if status == "reparse":
                note_skip(dpath, "directory")
                continue
            if ident is not None:
                if ident in seen_dirs:
                    continue
                seen_dirs.add(ident)
            kept_dirs.append(d)
        dirs[:] = kept_dirs
        for fname in sorted(files):
            fpath = Path(root) / fname
            status, ident = _entry_status(fpath)
            if status == "unstatable":
                note_unstatable(fpath, "file")
                continue
            if status == "reparse":
                note_skip(fpath, "file")
                continue
            if ident is not None:
                if ident in seen_files:
                    continue
                seen_files.add(ident)
                if identities is not None:
                    identities[str(fpath)] = ident
            collected.append(fpath)
    return collected


_READ_REFUSAL_FINDINGS: dict[str, tuple[str, str, str]] = {
    "oversized": (
        "SCAN-SKIPPED-OVERSIZED",
        "Skipped oversized file",
        "File exceeded max_file_bytes={max_file_bytes}.",
    ),
    "unstatable": (
        "SCAN-SKIPPED-UNREADABLE",
        "Skipped file whose metadata could not be read",
        "lstat() failed immediately before the read; the file was not inspected.",
    ),
    "unreadable": (
        "SCAN-SKIPPED-UNREADABLE",
        "Skipped unreadable file",
        "Opening or reading the file failed (e.g. access denied); it was not inspected.",
    ),
    "not-regular": (
        "SCAN-SKIPPED-NOT-REGULAR",
        "Skipped non-regular file",
        "The path is a link/reparse point, FIFO, device or other non-regular file at read time.",
    ),
    "changed": (
        "SCAN-SKIPPED-CHANGED",
        "Skipped file that changed identity during the scan",
        "The file's (device, inode) identity at read time differs from the walk/confinement check "
        "(replaced or swapped); its content was not read.",
    ),
}


def _read_refusal_finding(path: Path, reason: str, max_file_bytes: int) -> PostureFinding:
    fid, title, detail = _READ_REFUSAL_FINDINGS.get(
        reason, ("SCAN-SKIPPED-UNREADABLE", "Skipped unreadable file", f"Read refused ({reason}).")
    )
    return PostureFinding(
        finding_id=fid,
        severity="INFO",
        category="scanner",
        file_path=str(path),
        title=title,
        detail=detail.format(max_file_bytes=max_file_bytes),
        recommendation="Inspect the file separately if it contains cryptographic material.",
    )


def scan_path(
    target: str | Path,
    *,
    profile: str = "nsa-pp-26-4956",
    max_file_bytes: int = 16 * 1024 * 1024,
    max_lines_per_file: int = 1_000_000,
    confine_to: str | Path | None = None,
    max_private_key_parses_per_file: int = MAX_PRIVATE_KEY_PARSES_PER_FILE,
) -> PostureReport:
    """Recursively scan a file or directory for PQ/classical cryptographic posture and CBOM assets.

    Hardening: reparse points are skipped during walks, every collected file
    is re-validated against the resolved confinement root immediately before
    reading, each physical file is scanned at most once, per-file work is
    bounded by max_file_bytes and max_lines_per_file, and CBOM assets are
    deduplicated by resolved file identity.

    In addition, reads are fd-based with type and identity checks
    (a file swapped after the walk/confinement check is refused); per-file
    private-key parsing is capped (max_private_key_parses_per_file); a failure
    while inspecting one file is contained as SCAN-FILE-ERROR and never aborts
    the scan; unlistable directories, unstatable/unreadable files and an empty
    result (SCAN-NOTHING-INSPECTED) are reported instead of passing silently.
    The readiness_score formula is deliberately unchanged.
    """
    prof = validate_profile(profile)
    target_path = Path(target)
    if not target_path.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target_path}")

    findings: list[PostureFinding] = []
    assets: list[CryptoAsset] = []

    # Confinement root: defaults to the resolved target directory for
    # directory scans; an explicit single-file target is not dir-confined
    # unless confine_to is given. Re-validated per file immediately before read.
    if confine_to is not None:
        confine_root: Path | None = Path(confine_to).resolve()
    elif target_path.is_dir():
        confine_root = target_path.resolve()
    else:
        confine_root = None

    walk_identities: dict[str, tuple[int, int]] = {}
    files = _iter_target_files(target_path, findings=findings, identities=walk_identities)
    scanned = 0
    skipped = 0

    for fpath in files:
        suffix = fpath.suffix.lower()
        name_lower = fpath.name.lower()
        is_env = suffix in ENVELOPE_EXTENSIONS
        is_json = suffix in JSON_EXTENSIONS
        is_pem = suffix in PEM_EXTENSIONS
        is_cfg = suffix in CONFIG_EXTENSIONS or name_lower in CONFIG_FILENAMES

        if not (is_env or is_json or is_pem or is_cfg):
            continue

        if confine_root is not None:
            try:
                resolved = fpath.resolve()
            except OSError:
                resolved = None
            if resolved is None or not resolved.is_relative_to(confine_root):
                skipped += 1
                findings.append(
                    PostureFinding(
                        finding_id="SCAN-SKIPPED-UNCONFINED",
                        severity="INFO",
                        category="scanner",
                        file_path=str(fpath),
                        title="Skipped file resolving outside the confined scan root",
                        detail=f"Resolved path {resolved} is not inside {confine_root}.",
                        recommendation="Scan the intended root explicitly; check for links/reparse points.",
                    )
                )
                continue

        # An explicitly named single-file target outside any confinement root
        # may itself be a link (documented M29 behaviour); everything else must
        # be a regular, non-link file with its walk-time identity.
        allow_link = confine_root is None and fpath == target_path
        raw, reason = _read_file_checked(
            fpath,
            max_file_bytes,
            expected_identity=walk_identities.get(str(fpath)),
            allow_link=allow_link,
        )
        if raw is None:
            skipped += 1
            findings.append(_read_refusal_finding(fpath, reason, max_file_bytes))
            continue

        scanned += 1
        loc = str(fpath)
        try:
            if is_env:
                _scan_envelope_bytes(
                    raw,
                    location=loc,
                    profile=prof,
                    max_file_bytes=max_file_bytes,
                    findings=findings,
                    assets=assets,
                )
            elif is_json:
                _scan_json_bytes(
                    raw, profile=prof, location=loc, findings=findings, assets=assets
                )
            elif is_pem:
                _scan_pem_or_cert_bytes(
                    raw, profile=prof, location=loc, findings=findings, assets=assets,
                    max_lines=max_lines_per_file,
                    max_private_key_parses=max_private_key_parses_per_file,
                )
            elif is_cfg:
                _scan_config_bytes(
                    raw, profile=prof, location=loc, findings=findings, assets=assets,
                    max_lines=max_lines_per_file,
                    family=_config_family(name_lower, suffix),
                )
        except Exception as exc:
            # Backstop: no exception from one file may abort the scan.
            # Findings already emitted for this file are real observations and
            # are kept; the incomplete inspection is reported honestly.
            findings.append(
                PostureFinding(
                    finding_id="SCAN-FILE-ERROR",
                    severity="MEDIUM",
                    category="scanner",
                    file_path=loc,
                    title="File could not be fully inspected",
                    detail=(
                        f"Inspection raised {type(exc).__name__} part-way; findings already reported for "
                        "this file stand, the rest of its posture is UNVERIFIED. Other files were "
                        "scanned normally."
                    ),
                    recommendation="Inspect the file manually (OpenSSL/ASN.1 tooling) or replace it.",
                )
            )

    if scanned == 0:
        findings.append(
            PostureFinding(
                finding_id="SCAN-NOTHING-INSPECTED",
                severity="INFO",
                category="scanner",
                file_path=str(target_path),
                title="No file was inspected",
                detail=(
                    f"0 files were scanned ({skipped} skipped). The readiness score below reflects the "
                    "absence of findings, NOT a verified posture."
                ),
                recommendation="Check the target path, file types and permissions before relying on this report.",
            )
        )

    # Dedup CBOM assets by resolved file identity: the walk already scans
    # each physical file once; this pass additionally collapses assets that are
    # identical in every descriptive field and resolve to the same file, so a
    # file reached via multiple paths cannot yield duplicate CBOM components.
    unique_assets: list[CryptoAsset] = []
    seen_asset_keys: set[
        tuple[str, str, str, str, str | None, str | None, str | None, tuple[tuple[str, str], ...]]
    ] = set()
    for asset in assets:
        try:
            loc_key = os.path.normcase(str(Path(asset.location).resolve()))
        except OSError:
            loc_key = os.path.normcase(asset.location)
        key = (
            loc_key,
            asset.asset_type,
            asset.name,
            asset.algorithm,
            asset.primitive,
            asset.parameter_set,
            asset.oid,
            tuple(sorted(asset.extra_properties.items())),
        )
        if key in seen_asset_keys:
            continue
        seen_asset_keys.add(key)
        unique_assets.append(asset)
    assets = unique_assets

    counts: dict[str, int] = {sev: 0 for sev in SEVERITY_ORDER}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_WEIGHTS.get(f.severity, 0)

    readiness_score = max(0, min(100, 100 - penalty))
    return PostureReport(
        target=str(target_path),
        profile=prof,
        scanned_files=scanned,
        skipped_files=skipped,
        readiness_score=readiness_score,
        severity_counts=counts,
        findings=findings,
        assets=assets,
        generated_at=datetime.now(UTC).isoformat(),
    )
