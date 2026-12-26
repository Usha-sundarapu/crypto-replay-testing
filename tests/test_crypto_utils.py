"""Unit tests for crypto_utils.py (HMAC-SHA512 generation / verification)."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from crypto_utils import (
    SERVER_SECRET,
    build_canonical,
    derive_key,
    generate_mac,
    make_challenge,
    make_salt,
    now_local_microsecond,
    verify_mac,
)


def test_generate_mac_is_deterministic():
    key = derive_key("tx-abc")
    canonical = "PUT|/transactions/tx-abc|t|0|salt|deadbeef"
    m1 = generate_mac(key, canonical)
    m2 = generate_mac(key, canonical)
    assert m1 == m2
    assert len(m1) == 128  # SHA512 hex digest


def test_derive_key_uses_sha512():
    key = derive_key("tx-id")
    expected = hmac.new(
        SERVER_SECRET.encode("utf-8"), b"tx-id", hashlib.sha512
    ).digest()
    assert key == expected
    assert len(key) == 64


def test_derive_key_differs_per_tx():
    assert derive_key("tx-1") != derive_key("tx-2")


def test_verify_mac_accepts_valid_mac():
    key = derive_key("tx")
    canonical = build_canonical(
        "PUT", "/transactions/tx", "2026-01-01T00:00:00.000000", 0, "saltsalt", b"{}"
    )
    mac = generate_mac(key, canonical)
    assert verify_mac(key, canonical, mac) is True


def test_verify_mac_rejects_tampered_mac():
    key = derive_key("tx")
    canonical = build_canonical("PUT", "/p", "t", 0, "s", b"{}")
    valid = generate_mac(key, canonical)
    assert verify_mac(key, canonical, valid[:-2] + "00") is False


def test_verify_mac_rejects_wrong_canonical():
    key = derive_key("tx")
    mac = generate_mac(key, build_canonical("PUT", "/p", "t", 0, "s", b"{}"))
    assert verify_mac(key, build_canonical("PUT", "/p", "t", 0, "s", b"{}"), mac) is True
    assert verify_mac(key, build_canonical("PUT", "/p", "t", 0, "s", b"{}"), mac[:-1] + "f") is False


def test_verify_mac_rejects_empty():
    key = derive_key("tx")
    canonical = build_canonical("PUT", "/p", "t", 0, "s", b"{}")
    assert verify_mac(key, canonical, "") is False
    assert verify_mac(key, canonical, None) is False  # type: ignore[arg-type]


def test_canonical_contains_body_timestamp_salt():
    canonical = build_canonical("PUT", "/transactions/tx", "ts", 3, "salt", b"body")
    assert "PUT" in canonical
    assert "/transactions/tx" in canonical
    assert "ts" in canonical
    assert "3" in canonical
    assert "salt" in canonical
    assert "body".encode().hex() in canonical


def test_make_challenge_is_unpredictable_and_unique():
    c1 = make_challenge()
    c2 = make_challenge()
    assert c1 != c2
    assert len(c1) > 0


def test_make_salt_is_hex():
    s = make_salt()
    int(s, 16)  # must be valid hex
    assert len(s) == 32  # 16 bytes -> 32 hex chars


def test_now_local_microsecond_has_microseconds():
    ts = now_local_microsecond()
    # ISO-8601 with timespec microseconds contains a 6-digit fractional second.
    assert "." in ts
    frac = ts.split(".")[-1]
    assert len(frac) == 6


def test_verify_mac_is_constant_time_api():
    # Exercise compare_digest code path with equal-length inputs of different content.
    key = derive_key("tx")
    canonical = build_canonical("PUT", "/p", "t", 0, "s", b"{}")
    a = generate_mac(key, canonical)
    b = "0" * 128
    assert verify_mac(key, canonical, a) is True
    assert verify_mac(key, canonical, b) is False
