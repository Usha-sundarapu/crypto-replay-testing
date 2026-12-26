"""Cryptographic primitives for the Q2 replay-testing testbed.

Implementation decisions (NOT additional PDF requirements):
  * Server secret is a fixed shared string; per-transaction MAC keys are derived
    from it with HMAC-SHA512(tx_id).
  * Canonical message: "METHOD|PATH|TIMESTAMP|SALT_INDEX|SALT|HEX(raw_body)".
  * Timestamps are localized microsecond ISO-8601 strings (local wall clock).
  * Salt is a random hex string; salt_index is a small integer sequence.
  * MAC comparison uses hmac.compare_digest (constant time).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime

# Shared server secret. In production this would be loaded from a secure vault/env.
SERVER_SECRET: str = "frugal-q2-server-secret-v1"

KEY_DERIVATION_HASH = hashlib.sha512
MAC_HASH = hashlib.sha512


def derive_key(tx_id: str) -> bytes:
    """Derive a per-transaction MAC key from the server secret and tx_id."""
    return hmac.new(
        SERVER_SECRET.encode("utf-8"), tx_id.encode("utf-8"), KEY_DERIVATION_HASH
    ).digest()


def build_canonical(
    method: str,
    path: str,
    timestamp: str,
    salt_index: int,
    salt: str,
    raw_body: bytes,
) -> str:
    """Build the canonical message whose HMAC is the X-Frugal-Mac value.

    Construction (implementation decision):
        canonical = METHOD | PATH | TIMESTAMP | SALT_INDEX | SALT | HEX(raw_body)
    """
    body_hex = raw_body.hex()
    return f"{method.upper()}|{path}|{timestamp}|{salt_index}|{salt}|{body_hex}"


def generate_mac(key: bytes, canonical: str) -> str:
    """HMAC-SHA512(key, canonical) -> lowercase hex digest."""
    return hmac.new(key, canonical.encode("utf-8"), MAC_HASH).hexdigest()


def verify_mac(key: bytes, canonical: str, provided_mac: str) -> bool:
    """Constant-time MAC verification."""
    if not provided_mac:
        return False
    expected = generate_mac(key, canonical)
    return hmac.compare_digest(expected, provided_mac)


def make_challenge() -> str:
    """Server-issued one-time challenge token (nonce)."""
    return secrets.token_urlsafe(32)


def make_salt() -> str:
    """Random salt included in the canonical message."""
    return secrets.token_hex(16)


def now_local_microsecond() -> str:
    """Localized wall-clock timestamp with microsecond resolution."""
    return datetime.now().isoformat(timespec="microseconds")
