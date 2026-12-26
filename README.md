# Q2 — Cryptographic Replay Testing, Stateful Nonces & Hash-Chain API Chaining

Frugal Testing AI-Native Software Engineer Intern assessment — Q2 solution.

## Project objective
Build a complete, reproducible cryptographic replay-testing workflow: create a transaction, parse a server-issued challenge token and variable timestamp from **response headers**, dynamically generate an `X-Frugal-Mac` authentication header using HMAC-SHA512, perform an authenticated PUT update, then immediately resend the **exact same authenticated packet** within the 150 ms replay window and prove the backend detects and rejects the replay with transaction state mutated exactly once.

## Repository layout
```
main.py                 # FastAPI mock API (challenge/response + replay protection)
crypto_utils.py         # HMAC-SHA512, canonical message construction, key derivation
replay_guard.py         # Atomic check-and-mark server replay guard
client_workflow.py      # Client: POST, parse headers, MAC, PUT, replay, timing
conftest.py             # Pytest fixtures: live mock API on a free port
tests/test_crypto_utils.py   # Unit tests for HMAC-SHA512 generation/verification
tests/test_api_security.py   # Integration & security tests (29 tests)
reports/                # Generated execution_report.json + execution_report.md
requirements.txt        # fastapi, uvicorn, httpx, pytest
run_server.bat          # Windows: start the mock API
run_tests.bat           # Windows: run the pytest suite
run_workflow.bat        # Windows: run the end-to-end workflow client
```

## API endpoints
| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Liveness check |
| POST | `/transactions` | Create transaction; returns `tx_id`, challenge, timestamp, salt, salt-index in **response headers** (HTTP 201) |
| PUT | `/transactions/{tx_id}` | Authenticated, replay-protected update (HTTP 200 on first commit; 409 on replay) |
| GET | `/transactions/{tx_id}` | Inspect state (version, mutation_count, committed) |
| POST | `/_test/reset` | Clear state (test helper) |
| POST | `/_test/disable-replay-protection` | Test helper: disable replay guard (isolated negative test only) |
| POST | `/_test/enable-replay-protection` | Test helper: re-enable replay guard |

## Cryptographic protocol (challenge-response)
1. Client POSTs a raw JSON transaction body.
2. Server issues (in **headers**): `X-Frugal-Tx-Id`, `X-Frugal-Challenge` (one-time nonce), `X-Frugal-Timestamp` (localized microsecond ISO-8601), `X-Frugal-Salt`, `X-Frugal-Salt-Index`.
3. Client derives per-tx MAC key: `HMAC-SHA512(SERVER_SECRET, tx_id)`.
4. Client builds canonical message (implementation decision):
   `METHOD|PATH|TIMESTAMP|SALT_INDEX|SALT|HEX(raw_body)`
5. Client computes `X-Frugal-Mac = HMAC-SHA512(key, canonical)` (lowercase hex).
6. Client sends authenticated PUT with the same challenge/timestamp/salt headers + `X-Frugal-Mac`.
7. Server validates challenge freshness, verifies MAC in **constant time** (`hmac.compare_digest`), then atomically check-and-marks the challenge under a single lock and mutates state exactly once.
8. Any replay of the same packet is rejected (409) and cannot mutate state again.

## HMAC construction & verification (implementation decisions, not PDF requirements)
- Shared server secret loaded in `crypto_utils.SERVER_SECRET`.
- Per-transaction key derived with `HMAC-SHA512(server_secret, tx_id)`.
- Canonical message: `METHOD|PATH|TIMESTAMP|SALT_INDEX|SALT|HEX(raw_body)`.
- UTF-8 byte encoding throughout; raw request body hashed to hex in the canonical form.
- Salt is a random 16-byte hex string; salt_index is an integer sequence (starts at 0).
- MAC comparison uses `hmac.compare_digest` (constant time).

## Replay protection design
- `replay_guard.ReplayGuard` holds a `set` of used challenges guarded by one `threading.Lock`.
- `guard.attempt(challenge)` atomically check-and-marks: returns `True` on first use, `False` on duplicate.
- Server `update_transaction` performs validate → attempt → mutate under the **same** `STATE_LOCK`, so duplicate requests cannot bypass the check via timing/concurrency.
- Already-committed transactions are rejected before any mutation.

## Exact replay packet generation
The client re-dispatches the identical `AuthPacket` object: same `tx_id`, same PUT body bytes, same `X-Frugal-Timestamp`, same `X-Frugal-Challenge`, same salt, same `X-Frugal-Mac`. No fresh MAC or timestamp is generated for the replay. Header/body identity is asserted in `test_exact_replay_packet_identity`.

## 150 ms timing measurement
Replay timing is measured with `time.perf_counter()` (high-resolution monotonic clock): elapsed from first-PUT completion to replay dispatch (`replay_delay_ms`), plus the replay server round-trip (`replay_roundtrip_ms`). The value is **measured, not faked**. The requirement is that the replay is dispatched within the 150 ms window (`replay_delay_ms <= 150`).

## Install / reuse dependencies
Reuse the existing virtual environment at `.venv` (already contains fastapi, uvicorn, httpx, pytest). Or:
```
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
```

## Start the server
```
run_server.bat
```
or
```
.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```
Server is ready when `GET http://127.0.0.1:8000/health` returns `{"status":"ok"}`.

## Execute the workflow
```
run_workflow.bat
```
or
```
.venv\Scripts\python.exe client_workflow.py
```
Expected successful output: `put_status: 200`, `replay_status: 409`, `replay_blocked: True`, `mutation_count: 1`, `high_risk_alert: False`, alert message confirming no vulnerability.

## Run tests
```
run_tests.bat
```
or
```
.venv\Scripts\python.exe -m pytest -v --tb=short
```
Expected: `29 passed`.

## Expected outputs
- Successful (production): replay returns HTTP 409/401 (not 200/201), mutation_count == 1, no HIGH-RISK alert.
- Vulnerable (protection deliberately disabled, isolated negative test): replay returns HTTP 200, mutation_count >= 2, HIGH-RISK DATA-MUTATION VULNERABILITY ALERT emitted.

## Known limitations
- Single-process in-memory testbed; replay guard state does not survive server restart.
- Server secret is a fixed string for the testbed (production would use a vault/env).
- Challenge TTL fixed at 300 s.
- Timing measured client-side; network jitter affects round-trip but not the dispatch-window measurement.

## Assessment requirement mapping
See `reports/execution_report.json` (`requirements_mapping`) for per-requirement pass/fail based on the live run.

## Manual submission steps (not automated)
1. Record a sequential workflow walkthrough video showing: source directory/scripts, terminal logs of `run_server.bat`, `run_workflow.bat`, `run_tests.bat`, and GenAI prompt/usage history.
2. Upload the project folder to Google Drive with anyone-link view permission.
3. Include the Drive folder link in the final assessment PDF.
These steps must be performed manually; they cannot be scripted here.
