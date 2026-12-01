# Bidirectional federation canary runner — verification evidence

Date: 2026-12-02

## Delivered

- Added `deploy/run-federation-canary.py` to execute an explicitly confirmed staging canary between two configured gateways in both directions.
- The runner reads protected KEY=VALUE environment files without shell evaluation, rejects group/world-readable files, validates peer maps and distinct gateway identities, and requires `--confirm-staging` before network traffic.
- Each direction sends a unique canary message and retries the same message ID to check duplicate acknowledgement behavior. The existing federation adapter remains responsible for HTTPS endpoint validation, mTLS, HMAC, and acknowledgement validation.
- Added focused tests and documented the operational procedure and acceptance boundary.

## Verification

- `tests/test_federation_canary.py` and `tests/test_federation_preflight.py`: **10 passed**.
- Full gateway suite against two separate disposable PostgreSQL 18 databases (`iilp_merge_test`, `iilp_receiver_test`): **95 passed, 1 warning, 163.51 seconds**.
- Python compilation: passed.
- `git diff --check`: passed.
- Warning: Starlette `TestClient` deprecation notice recommending `httpx2`; no test failure.

## Evidence boundary

The automated tests use mocked delivery for the canary runner and local integration infrastructure for the gateway suite. The runner has **not** been executed against independent remote staging hosts. This evidence does not establish live partner connectivity, production certificate deployment, downstream business processing, or production readiness. Execute the documented runner only after two independent staging endpoints, receiver-issued peer tokens, CA trust bundles, and client certificates are provisioned.
