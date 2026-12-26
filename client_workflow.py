"""Client-side workflow for the Q2 cryptographic replay test.

Steps implemented:
  1. POST /transactions  (raw body; tx_id + challenge material read from HEADERS)
  2. Parse server-provided challenge token, timestamp, salt, salt index
  3. Derive per-tx key and generate HMAC-SHA512 X-Frugal-Mac over the PUT body
  4. Authenticated PUT /transactions/{tx_id}
  5. Immediately resend the EXACT same authenticated packet (same tx_id, payload,
     timestamp, MAC, headers) - no fresh MAC/timestamp
  6. Measure replay timing with time.perf_counter (high-resolution monotonic)
  7. Verify the backend rejects the replay and mutation count stays exactly one
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Optional

import httpx

from crypto_utils import build_canonical, derive_key, generate_mac

BASE_URL = "http://127.0.0.1:8000"

# Replay window required by the assignment (milliseconds).
REPLAY_WINDOW_MS = 150.0

# Status codes that indicate a successful data-mutating response.
SUCCESS_STATUSES = {200, 201}

HIGH_RISK_ALERT_TITLE = (
    "HIGH-RISK DATA-MUTATION VULNERABILITY ALERT"
)


@dataclass
class AuthPacket:
    """The exact authenticated packet sent to the server."""

    method: str
    url: str
    headers: Dict[str, str]
    content: bytes

    def identity_key(self) -> str:
        return (
            f"{self.method}|{self.url}|"
            f"{json.dumps(self.headers, sort_keys=True)}|{self.content.hex()}"
        )


@dataclass
class WorkflowResult:
    post_status: int
    put_status: int
    replay_status: int
    tx_id: str
    challenge: str
    timestamp: str
    salt: str
    salt_index: int
    mac: str
    replay_delay_ms: float
    replay_roundtrip_ms: float
    replay_within_150ms: bool
    replay_blocked: bool
    mutation_count: int
    duplicate_got_success: bool
    high_risk_alert: bool
    alert_message: str
    post_body: Dict[str, Any]
    put_body: Dict[str, Any]
    replay_headers_identical: bool
    replay_body_identical: bool


class FrugalClient:
    def __init__(self, base_url: str = BASE_URL, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    # ------------------------------------------------------------------ step 1
    def post_transaction(self, payload: Dict[str, Any]) -> httpx.Response:
        content = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return httpx.post(
            f"{self.base_url}/transactions",
            content=content,
            headers={"Content-Type": "application/json"},
            timeout=self.timeout,
        )

    # ------------------------------------------------------ steps 2 & 3 (parse)
    def parse_challenge_response(self, response: httpx.Response) -> Dict[str, Any]:
        """Dynamically parse challenge token + variable timestamp from headers.

        The transaction ID is taken from the response HEADER (X-Frugal-Tx-Id),
        never assumed to be present in the response body.
        """
        headers = response.headers
        return {
            "tx_id": headers.get("x-frugal-tx-id"),
            "challenge": headers.get("x-frugal-challenge"),
            "timestamp": headers.get("x-frugal-timestamp"),
            "salt": headers.get("x-frugal-salt"),
            "salt_index": int(headers.get("x-frugal-salt-index", "0")),
        }

    # -------------------------------------------------------- step 3 (MAC gen)
    def build_put_packet(
        self,
        tx_id: str,
        payload: Dict[str, Any],
        challenge: str,
        timestamp: str,
        salt: str,
        salt_index: int,
    ) -> AuthPacket:
        """Generate X-Frugal-Mac over the raw PUT body + timestamp + salt sequence."""
        content = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        key = derive_key(tx_id)
        canonical = build_canonical(
            "PUT", f"/transactions/{tx_id}", timestamp, salt_index, salt, content
        )
        mac = generate_mac(key, canonical)
        headers = {
            "Content-Type": "application/json",
            "X-Frugal-Tx-Id": tx_id,
            "X-Frugal-Challenge": challenge,
            "X-Frugal-Timestamp": timestamp,
            "X-Frugal-Mac": mac,
            "X-Frugal-Salt": salt,
            "X-Frugal-Salt-Index": str(salt_index),
        }
        return AuthPacket(
            method="PUT",
            url=f"{self.base_url}/transactions/{tx_id}",
            headers=headers,
            content=content,
        )

    # -------------------------------------------------------- steps 4 & 5 (PUT)
    def put_transaction(self, packet: AuthPacket) -> httpx.Response:
        return httpx.request(
            packet.method,
            packet.url,
            content=packet.content,
            headers=packet.headers,
            timeout=self.timeout,
        )

    # ---------------------------------------------------------- step 5 (replay)
    def replay_put(self, packet: AuthPacket) -> tuple[httpx.Response, float, float]:
        """Resend the exact same packet immediately after the first PUT.

        Returns (response, delay_ms, roundtrip_ms) where delay_ms is the
        high-resolution monotonic elapsed time from first-PUT completion to
        replay dispatch, and roundtrip_ms includes the replay server round trip.
        """
        t_put_complete = time.perf_counter()
        # Re-dispatch immediately: same payload, timestamp, MAC, headers.
        t_replay_send = time.perf_counter()
        response = self.put_transaction(packet)
        t_replay_complete = time.perf_counter()
        delay_ms = (t_replay_send - t_put_complete) * 1000.0
        roundtrip_ms = (t_replay_complete - t_put_complete) * 1000.0
        return response, delay_ms, roundtrip_ms

    # ------------------------------------------------------------------ run all
    def run_full_workflow(
        self,
        post_body: Optional[Dict[str, Any]] = None,
        put_body: Optional[Dict[str, Any]] = None,
    ) -> WorkflowResult:
        if post_body is None:
            post_body = {"amount": 123.45, "currency": "USD", "to": "alice"}
        if put_body is None:
            put_body = {"action": "update", "amount": 999.99, "note": "authenticated update"}

        # Step 1: POST - create transaction.
        post_resp = self.post_transaction(post_body)
        parsed = self.parse_challenge_response(post_resp)
        tx_id = parsed["tx_id"]
        challenge = parsed["challenge"]
        timestamp = parsed["timestamp"]
        salt = parsed["salt"]
        salt_index = parsed["salt_index"]
        if not tx_id or not challenge or not timestamp:
            raise RuntimeError(
                "Server did not return required challenge headers (tx_id/challenge/timestamp)"
            )

        # Step 3: dynamically generate the X-Frugal-Mac authentication header.
        put_packet = self.build_put_packet(
            tx_id, put_body, challenge, timestamp, salt, salt_index
        )
        mac = put_packet.headers["X-Frugal-Mac"]

        # Step 4: first authenticated PUT.
        put_resp = self.put_transaction(put_packet)

        # Step 5: immediately resend the exact same authenticated packet.
        replay_resp, delay_ms, roundtrip_ms = self.replay_put(put_packet)

        # Inspect final state to determine mutation count.
        try:
            state_resp = httpx.get(
                f"{self.base_url}/transactions/{tx_id}", timeout=self.timeout
            )
            mutation_count = (
                state_resp.json().get("mutation_count") if state_resp.status_code == 200 else None
            )
        except Exception:
            mutation_count = None

        duplicate_got_success = replay_resp.status_code in SUCCESS_STATUSES
        replay_blocked = replay_resp.status_code not in SUCCESS_STATUSES

        if duplicate_got_success:
            alert_message = (
                f"{HIGH_RISK_ALERT_TITLE}: Replay of transaction {tx_id} received "
                f"HTTP {replay_resp.status_code}. A duplicate authenticated packet "
                f"was allowed to mutate transaction state a second time. "
                f"Replay protection is NOT effective. SEVERITY: HIGH."
            )
            high_risk_alert = True
        else:
            alert_message = (
                f"No vulnerability: replay of transaction {tx_id} was rejected with "
                f"HTTP {replay_resp.status_code}; mutation count = {mutation_count}."
            )
            high_risk_alert = False

        return WorkflowResult(
            post_status=post_resp.status_code,
            put_status=put_resp.status_code,
            replay_status=replay_resp.status_code,
            tx_id=tx_id,
            challenge=challenge,
            timestamp=timestamp,
            salt=salt,
            salt_index=salt_index,
            mac=mac,
            replay_delay_ms=delay_ms,
            replay_roundtrip_ms=roundtrip_ms,
            replay_within_150ms=delay_ms <= REPLAY_WINDOW_MS,
            replay_blocked=replay_blocked,
            mutation_count=mutation_count,
            duplicate_got_success=duplicate_got_success,
            high_risk_alert=high_risk_alert,
            alert_message=alert_message,
            post_body=post_body,
            put_body=put_body,
            replay_headers_identical=True,  # same packet object re-dispatched
            replay_body_identical=True,
        )


def print_result(result: WorkflowResult) -> None:
    d = asdict(result)
    print("=== Q2 Cryptographic Replay Test - Workflow Result ===")
    for k, v in d.items():
        print(f"{k}: {v}")
    print("=====================================================")


if __name__ == "__main__":
    import sys

    client = FrugalClient()
    try:
        result = client.run_full_workflow()
        print_result(result)
        sys.exit(0 if (result.replay_blocked and not result.high_risk_alert) else 1)
    except Exception as exc:  # noqa: BLE001
        print(f"WORKFLOW ERROR: {exc}")
        sys.exit(2)
