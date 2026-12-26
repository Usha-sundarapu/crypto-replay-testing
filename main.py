"""FastAPI mock API for the Q2 cryptographic replay-testing testbed.

Endpoints:
  POST   /transactions        - create a transaction; returns challenge, timestamp,
                                salt, salt index and tx_id in RESPONSE HEADERS.
  PUT    /transactions/{tx_id}- authenticated update; validates MAC + replay guard,
                                then mutates state exactly once.
  GET    /transactions/{tx_id} - inspect transaction state (version / mutation count).
  GET    /health              - liveness check.
  POST   /_test/reset         - clear all in-memory state (test helper).
  POST   /_test/disable-replay-protection - test helper: disable replay guard.
  POST   /_test/enable-replay-protection  - test helper: re-enable replay guard.

Security protocol (challenge-response):
  1. Client POSTs a raw transaction body.
  2. Server issues tx_id (header X-Frugal-Tx-Id), a one-time challenge
     (X-Frugal-Challenge), a localized microsecond timestamp (X-Frugal-Timestamp),
     a salt (X-Frugal-Salt) and salt index (X-Frugal-Salt-Index).
  3. Client builds canonical message over the PUT request body, timestamp, salt
     index, salt and derives a per-tx HMAC-SHA512 key; sends X-Frugal-Mac.
  4. Server validates challenge freshness, verifies MAC in constant time, then
     atomically check-and-marks the challenge and mutates state under one lock.
  5. Any replay of the same authenticated packet is rejected (409) and cannot
     mutate state a second time.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any, Dict

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from crypto_utils import (
    SERVER_SECRET,
    build_canonical,
    derive_key,
    make_challenge,
    make_salt,
    now_local_microsecond,
    verify_mac,
)
from replay_guard import ReplayGuard

app = FastAPI(
    title="Frugal Testing Q2 Mock API - Cryptographic Replay Testbed",
    version="1.0.0",
)

# In-memory testbed state (single process, single lock = atomicity boundary).
STATE_LOCK = threading.Lock()
transactions: Dict[str, Dict[str, Any]] = {}
guard = ReplayGuard(ttl_seconds=300.0)

# Toggle for the isolated negative test only. Enabled by default.
REPLAY_PROTECTION_ENABLED: bool = True


def _parse_json_body(raw_body: bytes) -> dict:
    try:
        return json.loads(raw_body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="invalid JSON body")


def _require_fields(payload: dict, fields) -> None:
    for field in fields:
        if field not in payload:
            raise HTTPException(status_code=400, detail=f"missing field: {field}")


@app.get("/health")
def health():
    return {"status": "ok", "service": "frugal-q2-mock-api"}


@app.post("/transactions", status_code=201)
async def create_transaction(request: Request):
    """Create a pending transaction and issue challenge material in headers."""
    raw_body = await request.body()
    payload = _parse_json_body(raw_body)
    _require_fields(payload, ("amount", "currency", "to"))

    tx_id = uuid.uuid4().hex
    challenge = make_challenge()
    timestamp = now_local_microsecond()
    salt = make_salt()
    salt_index = 0

    with STATE_LOCK:
        transactions[tx_id] = {
            "tx_id": tx_id,
            "payload": payload,
            "challenge": challenge,
            "timestamp": timestamp,
            "salt": salt,
            "salt_index": salt_index,
            "version": 0,
            "committed": False,
            "created_at": time.time(),
            "updated_at": None,
            "final_payload": None,
        }
        # Record issuance time for expiry; the challenge becomes "used" only on
        # a successful authenticated PUT (see guard.attempt).
        guard.register_challenge(challenge, timestamp)

    headers = {
        "X-Frugal-Tx-Id": tx_id,
        "X-Frugal-Challenge": challenge,
        "X-Frugal-Timestamp": timestamp,
        "X-Frugal-Salt": salt,
        "X-Frugal-Salt-Index": str(salt_index),
        "Access-Control-Expose-Headers": (
            "X-Frugal-Tx-Id, X-Frugal-Challenge, X-Frugal-Timestamp, "
            "X-Frugal-Salt, X-Frugal-Salt-Index"
        ),
    }
    return JSONResponse(
        status_code=201,
        content={
            "status": "pending",
            "message": "transaction created; authenticate PUT to commit",
        },
        headers=headers,
    )


@app.put("/transactions/{tx_id}")
async def update_transaction(tx_id: str, request: Request):
    """Authenticated, replay-protected transaction update.

    Atomic validate-and-mutate under STATE_LOCK:
      1. resolve transaction
      2. reject if already committed (replay after commit)
      3. challenge presence + freshness
      4. constant-time MAC verification
      5. atomic check-and-mark of challenge (replay -> 409)
      6. mutate state exactly once (version += 1, committed = True)
    """
    raw_body = await request.body()
    tx_id_hdr = request.headers.get("x-frugal-tx-id")
    challenge = request.headers.get("x-frugal-challenge")
    timestamp = request.headers.get("x-frugal-timestamp")
    mac = request.headers.get("x-frugal-mac")
    salt = request.headers.get("x-frugal-salt")
    salt_index_raw = request.headers.get("x-frugal-salt-index", "0")

    if not all([challenge, timestamp, mac is not None, salt is not None]):
        return JSONResponse(
            status_code=401, content={"error": "missing authentication headers"}
        )

    if tx_id_hdr != tx_id:
        return JSONResponse(
            status_code=400, content={"error": "transaction id mismatch"}
        )

    try:
        salt_index = int(salt_index_raw)
    except ValueError:
        return JSONResponse(status_code=400, content={"error": "invalid salt index"})

    with STATE_LOCK:
        tx = transactions.get(tx_id)
        if tx is None:
            return JSONResponse(status_code=404, content={"error": "not found"})

        # Duplicate after a successful commit cannot mutate state again.
        if tx["committed"]:
            return JSONResponse(
                status_code=409,
                content={
                    "error": "transaction already committed; replay rejected",
                    "mutation_count": tx["version"],
                },
            )

        # Challenge freshness (variable, server-provided timestamp).
        if time.time() - tx.get("created_at", 0) > guard.ttl_seconds:
            return JSONResponse(status_code=401, content={"error": "challenge expired"})

        # Constant-time HMAC-SHA512 verification over the raw PUT body.
        key = derive_key(tx_id)
        canonical = build_canonical(
            "PUT", f"/transactions/{tx_id}", timestamp, salt_index, salt, raw_body
        )
        if not verify_mac(key, canonical, mac):
            return JSONResponse(status_code=401, content={"error": "invalid MAC"})

        # ATOMIC replay check + state mutation under the same lock.
        if REPLAY_PROTECTION_ENABLED and not guard.attempt(challenge):
            return JSONResponse(
                status_code=409,
                content={
                    "error": "replay detected: challenge already used",
                    "mutation_count": tx["version"],
                },
            )

        tx["committed"] = True
        tx["version"] += 1
        tx["updated_at"] = time.time()
        try:
            tx["final_payload"] = json.loads(raw_body.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            tx["final_payload"] = None

    return JSONResponse(
        status_code=200,
        content={
            "status": "committed",
            "tx_id": tx_id,
            "version": tx["version"],
            "mutation_count": tx["version"],
            "message": "transaction committed exactly once",
        },
    )


@app.get("/transactions/{tx_id}")
def get_transaction(tx_id: str):
    tx = transactions.get(tx_id)
    if tx is None:
        return JSONResponse(status_code=404, content={"error": "not found"})
    return {
        "tx_id": tx_id,
        "version": tx["version"],
        "mutation_count": tx["version"],
        "committed": tx["committed"],
    }


@app.post("/_test/reset")
def _test_reset():
    with STATE_LOCK:
        transactions.clear()
        guard.reset()
    globals()["REPLAY_PROTECTION_ENABLED"] = True
    return {"status": "reset"}


@app.post("/_test/disable-replay-protection")
def _test_disable_replay_protection():
    globals()["REPLAY_PROTECTION_ENABLED"] = False
    return {"status": "replay protection disabled"}


@app.post("/_test/enable-replay-protection")
def _test_enable_replay_protection():
    globals()["REPLAY_PROTECTION_ENABLED"] = True
    return {"status": "replay protection enabled"}
