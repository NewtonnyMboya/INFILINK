# IILP Gateway service

Executable FastAPI gateway starter with SQLite persistence for local development.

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

Run the automated tests with `pytest` from this directory. They cover health, administrator authentication, partner isolation, duplicate IDs, revocation, signed requests, replay rejection, rate limits, daily quotas and audit events.

OpenAPI docs are available at `/docs` during local development.

## API

- `GET /health` — health check.
- `POST /api/iilp/v1/partners` — administrator registers a partner and receives its token once; optional `rate_limit_per_minute` (default 60) and `daily_quota` (default 10000) settings can be supplied.
- `GET /api/iilp/v1/partners` — administrator lists partner metadata (never token values).
- `GET /api/iilp/v1/audit` — administrator reads security and operational audit metadata.
- `POST /api/iilp/v1/partners/{partner_id}/revoke` — administrator revokes a partner token.
- `POST /api/iilp/v1/partner/messages` — partner submits a message.
- `GET /api/iilp/v1/partner/messages` — partner retrieves only its own messages.

Administrator routes require `Authorization: Bearer <IILP_ADMIN_KEY>`. Partner routes require the one-time partner token in the same header. Message submission also requires `X-IILP-Timestamp` (Unix seconds), `X-IILP-Nonce` (a fresh random value of 16–128 URL-safe characters), and `X-IILP-Signature` (HMAC-SHA256 hex). Sign the exact raw request body using `timestamp + newline + nonce + newline + raw_body`; the partner API token is the HMAC key. The gateway validates the timestamp window, compares signatures in constant time, and stores each nonce per partner to prevent replay. Never log or expose partner tokens.

## Important implementation limits

This is an initial implementation, not production-certified financial infrastructure. It currently uses SQLite, has no delivery queue, no bank adapter and no TLS termination. Before production, migrate persistence to PostgreSQL, extend rate limiting/audit storage for multi-instance operation and add observability, deploy behind TLS, and complete security and isolation tests. Keep the admin key and token pepper in a managed secret store.
