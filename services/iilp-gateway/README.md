# IILP Gateway service

Executable FastAPI gateway with SQLite local development and PostgreSQL deployment support.

## Local setup

```bash
cd services/iilp-gateway
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
# Set IILP_ADMIN_KEY and IILP_TOKEN_PEPPER to different random secrets.
set -a && . ./.env && set +a
uvicorn app:app --host 127.0.0.1 --port 8080
```

Run the SQLite suite with pytest -q tests. The dedicated GitHub Actions workflow .github/workflows/iilp-postgres.yml runs real PostgreSQL 16 integration tests. To run them locally, set IILP_TEST_POSTGRES_URL to a disposable PostgreSQL database whose name ends in _test and run pytest -q tests/test_postgres_integration.py; the fixture rejects other database names. Never point it at production.

OpenAPI docs are available at `/docs` during local development.

## Database configuration

SQLite remains the default for local development. To use PostgreSQL, install the standard requirements and set `IILP_DATABASE_URL` to a PostgreSQL connection URL held in the deployment secret store:

```bash
IILP_DATABASE_URL=postgresql://USER:PASSWORD@DB_HOST:5432/DB_NAME
```

The service creates and migrates its PostgreSQL schema at startup using an ordered migration registry. Migration versions 1–3 establish the baseline schema, explicit delivery-job leases and per-claim fencing tokens. Because migrations currently run at startup, the database role needs DDL privileges; split migration execution from the runtime identity before claiming a DML-only least-privilege deployment.

The delivery worker uses PostgreSQL row-level locking with `FOR UPDATE SKIP LOCKED` so multiple workers can claim different jobs without competing for the same row. SQLite continues to use `BEGIN IMMEDIATE`.

## API

- `GET /health` — health check.
- `POST /api/iilp/v1/partners` — administrator registers a partner and receives its token once; optional `rate_limit_per_minute` (default 60) and `daily_quota` (default 10000) settings can be supplied.
- `GET /api/iilp/v1/partners` — administrator lists partner metadata (never token values).
- `GET /api/iilp/v1/audit` — administrator reads security and operational audit metadata.
- `GET /api/iilp/v1/delivery-jobs` — administrator inspects the durable delivery outbox (filter with `?status=pending|processing|delivered|failed`).
- `delivery_worker.py` — leases ready jobs, calls an explicitly configured adapter, records acknowledgements, and retries failures with capped exponential backoff.
- `POST /api/iilp/v1/partners/{partner_id}/revoke` — administrator revokes a partner token.
- `POST /api/iilp/v1/partner/messages` — partner submits a message.
- `GET /api/iilp/v1/partner/messages` — partner retrieves only its own messages.

Administrator routes require `Authorization: Bearer <IILP_ADMIN_KEY>`. Partner routes require the one-time partner token in the same header. Message submission also requires `X-IILP-Timestamp` (Unix seconds), `X-IILP-Nonce` (a fresh random value of 16–128 URL-safe characters), and `X-IILP-Signature` (HMAC-SHA256 hex). Sign the exact raw request body using `timestamp + newline + nonce + newline + raw_body`; the partner API token is the HMAC key. The gateway validates the timestamp window, compares signatures in constant time, and stores each nonce per partner to prevent replay. Never log or expose partner tokens.

## Important implementation limits

This is an initial implementation, not production-certified financial infrastructure. It supports SQLite and PostgreSQL with a durable transactional outbox, and includes a transport-agnostic worker, but does not include a bank adapter or an approved external delivery adapter. Accepted messages and their pending outbox jobs are written in the same database transaction. The worker marks a job delivered only when its configured adapter returns successfully. Adapter configuration is mandatory; the worker refuses to start without `IILP_DELIVERY_ADAPTER=module:function`. Implement and approve an adapter that uses HTTPS, destination allowlists, strict timeouts, outbound authentication and idempotency before enabling delivery. Retries use exponential backoff and a configurable maximum attempt count (`IILP_DELIVERY_MAX_ATTEMPTS`, default 8); expired processing leases can be reclaimed after `IILP_DELIVERY_LEASE_SECONDS` (default 300). Run `python delivery_worker.py` as a separate supervised process after configuring the adapter. PostgreSQL support is implemented, but has not yet been validated against a live PostgreSQL server in this Android environment. Before production, run the PostgreSQL integration suite against a real server, extend rate limiting to a shared atomic counter for multi-instance operation, add observability, deploy behind TLS, and complete security and isolation tests. Keep the admin key and token pepper in a managed secret store.
