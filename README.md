# Cryptographic Replay Testing
### Stateful Nonces & Hash-Chain API Chaining

A reproducible API security-testing project that demonstrates dynamic cryptographic authentication, stateful replay protection, and secure transaction updates.

![Python](https://img.shields.io/badge/Python-3.14-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-API-green)
![Security](https://img.shields.io/badge/HMAC-SHA512-Secure-purple)
![Tests](https://img.shields.io/badge/Tests-29%20Passed-brightgreen)

## Overview

This project tests whether an API can prevent an authenticated request from being reused to perform the same transaction multiple times.

The test workflow creates a transaction, obtains security information from the server, generates a cryptographic authentication header, updates the transaction, and then deliberately resends the exact same request.

The backend must identify the duplicate request and reject it without modifying the transaction again.

## Project Goals

- Create transactions dynamically through API requests.
- Extract transaction IDs, challenges, timestamps, and salt values from response headers.
- Generate authentication headers using HMAC-SHA512.
- Perform authenticated transaction updates.
- Simulate an exact request replay within 150 ms.
- Detect and reject duplicate requests.
- Ensure transaction state is modified only once.
- Generate execution reports and automated test evidence.

## System Architecture

![System Architecture](arc.png)

The architecture consists of a client workflow, a mock API server, cryptographic utilities, a replay protection component, and transaction state management.

The client creates and authenticates requests, while the server validates the authentication data and checks whether the challenge has already been used.

If the request is valid and new, the transaction is updated. If the same request is received again, the server rejects it with HTTP 409 Conflict.

## How It Works

### 1. Create a transaction

The client sends a POST request to `/transactions`.

The server creates a transaction and returns its transaction ID and security challenge information through response headers.

### 2. Generate authentication data

The client extracts the server-provided challenge, timestamp, salt, and salt index.

It derives a transaction-specific key and constructs a canonical message using the request method, path, timestamp, salt information, and raw request body.

The client generates an HMAC-SHA512 authentication value and includes it in the `X-Frugal-Mac` header.

### 3. Update the transaction

The client sends an authenticated PUT request to `/transactions/{tx_id}`.

The server validates the challenge and verifies the MAC using constant-time comparison.

### 4. Simulate a replay attack

After the first successful update, the client immediately resends the exact same authenticated packet within the 150 ms replay-dispatch window.

The replay contains the same transaction ID, request body, challenge, timestamp, salt, and MAC.

### 5. Verify replay protection

The server checks whether the challenge has already been used.

If the challenge is already consumed, the server rejects the duplicate request with HTTP 409 Conflict.

The transaction must remain unchanged after the replay.

**Expected secure result:**
- First PUT: HTTP 200
- Replay PUT: HTTP 409
- Mutation count: 1
- Replay blocked: True
- High-risk alert: False

## Key Features

- Dynamic challenge-response authentication
- HMAC-SHA512 request authentication
- Transaction-specific key derivation
- Stateful challenge and replay protection
- Exact authenticated packet replay
- Atomic replay validation and transaction mutation
- Constant-time MAC comparison
- Concurrent replay testing
- Invalid authentication rejection
- Security vulnerability detection
- JSON and Markdown execution reports

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Check server availability |
| POST | `/transactions` | Create a transaction and issue challenge data |
| PUT | `/transactions/{tx_id}` | Authenticate and update a transaction |
| GET | `/transactions/{tx_id}` | Inspect transaction state |
| POST | `/_test/reset` | Reset server state for testing |
| POST | `/_test/disable-replay-protection` | Disable protection for an isolated negative test |
| POST | `/_test/enable-replay-protection` | Re-enable replay protection |

## Technology Stack

| Technology | Usage |
|---|---|
| Python | Core implementation |
| FastAPI | Local mock API server |
| HMAC-SHA512 | Cryptographic request authentication |
| HTTPX | API request execution |
| Pytest | Automated testing |
| Uvicorn | Local API server |
| Threading Lock | Atomic replay protection |

## Project Structure

```text
Cryptographic-Replay-Testing/
│
├── main.py
├── client_workflow.py
├── crypto_utils.py
├── replay_guard.py
├── conftest.py
│
├── tests/
│   ├── test_crypto_utils.py
│   └── test_api_security.py
│
├── reports/
│   ├── execution_report.json
│   └── execution_report.md
│
├── generate_reports.py
├── requirements.txt
├── run_server.bat
├── run_workflow.bat
├── run_tests.bat
├── .gitignore
└── README.md
```

## Installation

### Requirements

- Windows 10 or Windows 11
- Python
- VS Code or another Python IDE

Activate the existing virtual environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies if required:

```powershell
python -m pip install -r requirements.txt
```

## Running the Project

### Start the API server

```powershell
.\run_server.bat
```

Alternatively:

```powershell
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Check server health at:

`http://127.0.0.1:8000/health`

### Execute the workflow

Open a second terminal and run:

```powershell
.\run_workflow.bat
```

Or:

```powershell
.\.venv\Scripts\python.exe client_workflow.py
```

### Run automated tests

```powershell
.\run_tests.bat
```

Or:

```powershell
.\.venv\Scripts\python.exe -m pytest -v --tb=short
```

## Test Results

The documented execution run recorded:

**29 tests passed**

The suite verifies:

- Transaction creation
- Dynamic header extraction
- HMAC generation and verification
- Successful authenticated updates
- Exact replay packet identity
- Replay timing within 150 ms
- Duplicate request rejection
- Transaction mutation count integrity
- Concurrent replay protection
- Invalid MAC rejection
- High-risk alert generation during deliberately vulnerable testing

Execution evidence is available in:

- `reports/execution_report.json`
- `reports/execution_report.md`

## Security Design

Replay protection is implemented using a stateful challenge store and an atomic check-and-mark operation.

The server validates the request, checks challenge usage, and performs transaction mutation under coordinated locking.

This prevents duplicate requests from bypassing replay detection through concurrent execution.

The MAC is verified using `hmac.compare_digest` to avoid ordinary timing-sensitive string comparison.

## Known Limitations

- The API is a local mock server designed for security testing.
- Transaction and replay state are stored in memory.
- Replay state does not persist across server restarts.
- The testbed uses a fixed server secret.
- Challenge expiration is configured with a 300-second TTL.
- Client-side timing measurements may be affected by system load and scheduling.
- The implementation is not a production payment-processing service.

## Assessment Submission

The project supports the Frugal Testing AI-Native Software Engineer Intern assessment.

Before final submission:

- Record a walkthrough showing the source code, server, workflow, and test execution.
- Include execution reports and relevant evidence.
- Show the required GenAI prompt and usage history.
- Upload the complete source project and walkthrough video to Google Drive.
- Set sharing to Anyone with the link — Viewer.
- Include the Drive folder link in the final assessment PDF.

## Conclusion

This project demonstrates a secure, stateful API testing workflow that dynamically authenticates transaction updates and detects replay attacks.

By combining HMAC-SHA512 authentication, challenge tracking, atomic replay protection, and automated security assertions, the framework verifies that an authenticated request cannot be reused to perform the same transaction mutation twice.

It provides a reproducible test environment for evaluating API authentication, request integrity, and replay safety.
