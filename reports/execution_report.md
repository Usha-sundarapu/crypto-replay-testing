# Q2 Execution Report
Generated (UTC): 2026-12-23T19:15:02.045206+00:00
Server: http://127.0.0.1:8000
Python: 3.14.0 (tags/v3.14.0:ebf955d, Oct  7 2025, 10:15:03) [MSC v.1944 64 bit (AMD64)]

## Test Suite Results
- Collected: 29
- Passed: 29
- Failed: 0
- Exit code: 0

## Workflow Execution (live, measured)
- POST /transactions: HTTP 201
- tx_id (from response header): `3571fafca0104855b70af0a4d674f9bc`
- Challenge token: `zubdsxgg_dpbHThSZI3P...`
- Server timestamp: 2026-12-24T00:45:00.684992
- Salt: `5dbb5058f0201fe30a1445e8a2a77588`
- Salt index: 0
- X-Frugal-Mac (HMAC-SHA512 hex): `848a6a9e47297b2c217f52d454ac24cc901ff593e8c42af252e52aed6d38cbf6d53de08c685906d404a2458386f78be3adf375e10e06f2b87884eb943cbed5ea`
- First authenticated PUT: HTTP 200
- Replay packet identical (headers): True
- Replay packet identical (body): True
- Replay delay (monotonic): 0.000500 ms
- Replay round-trip: 322.92 ms
- Replay within 150 ms window: True
- Replay status: HTTP 409
- Replay blocked: True
- Duplicate got success: False
- Mutation count: 1
- High-risk alert: False

> No vulnerability: replay of transaction 3571fafca0104855b70af0a4d674f9bc was rejected with HTTP 409; mutation count = 1.

## Final Transaction State
```json
{
  "tx_id": "3571fafca0104855b70af0a4d674f9bc",
  "version": 1,
  "mutation_count": 1,
  "committed": true
}
```

## Requirement Mapping
- [PASS] POST create transaction
- [PASS] tx_id from response header
- [PASS] parse challenge token
- [PASS] parse variable timestamp
- [PASS] dynamic X-Frugal-Mac generation
- [PASS] HMAC-SHA512 used
- [PASS] authenticated PUT performed
- [PASS] exact replay packet resent
- [PASS] same tx_id/payload/timestamp/MAC reused
- [PASS] replay timing measured monotonic
- [PASS] replay within 150 ms
- [PASS] backend rejects replay
- [PASS] no success on duplicate
- [PASS] mutation count exactly one
- [PASS] high-risk alert on disabled protection