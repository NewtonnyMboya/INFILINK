# IILP federation local acceptance evidence — 2026-12-01

## Result

**PASS — 85 tests passed, 1 deprecation warning, 128.23 seconds.** The full gateway test suite was run with both federation PostgreSQL integration paths enabled. No tests were skipped in this run.

## Test environment

- Execution environment: Debian 13 PRoot on the developer's Android device.
- PostgreSQL: disposable local PostgreSQL instance listening on `127.0.0.1:55432`.
- Sender database: `iilp_merge_test`.
- Receiver database: `iilp_receiver_test`.
- The recovery test enforces `_test` database names and creates isolated per-run schemas in each database.
- Test certificates and keys are generated temporarily by the tests and removed with their temporary directories.

## Reproduction

```sh
cd services/iilp-gateway
IILP_TEST_POSTGRES_URL='postgresql://overflowuid@127.0.0.1:55432/iilp_merge_test' \
IILP_TEST_POSTGRES_PEER_URL='postgresql://overflowuid@127.0.0.1:55432/iilp_receiver_test' \
  .venv/bin/python -m pytest -q
```

The two dedicated federation integration tests were also run separately:

```sh
IILP_TEST_POSTGRES_URL='postgresql://overflowuid@127.0.0.1:55432/iilp_merge_test' \
IILP_TEST_POSTGRES_PEER_URL='postgresql://overflowuid@127.0.0.1:55432/iilp_receiver_test' \
  .venv/bin/python -m pytest -q tests/test_federation_process.py tests/test_federated_worker_recovery.py
```

Result: **2 passed in 63.04 seconds**.

## Behaviors exercised

- A distinct sender Python process invokes the production federation adapter and delivery worker.
- A distinct receiver Uvicorn process requires a trusted client certificate over TLS.
- Authenticated delivery persists to the receiver inbox.
- Receiver restart does not lose the accepted inbox message.
- Duplicate delivery remains idempotent.
- Peer revocation prevents subsequent delivery from writing to the inbox.
- An unavailable receiver causes a durable sender outbox retry.
- A sender worker crash after receiver acceptance is recovered after lease expiry; the sender marks delivery complete while the receiver retains exactly one inbox row.
- Both PostgreSQL databases are separate disposable databases; per-test gateway schemas are isolated.

## Warning and limitations

The run emitted one Starlette deprecation warning: `httpx` integration with `starlette.testclient` is deprecated and recommends `httpx2`. It did not fail any test.

This is local process-isolation and PostgreSQL integration evidence. It does **not** prove deployment on two physical hosts, public DNS reachability, production CA issuance, production secret management, production backup/restore, external alert routing, or production operational readiness. Do not promote to production based on this local report alone.
