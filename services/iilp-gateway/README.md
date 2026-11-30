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

Run the automated tests with `pytest` from this directory. They cover health, administrator authentication, partner isolation, duplicate IDs, revocation, signed requests, replay rejection, rate limits, daily quotas and audit events.

OpenAPI docs are available at `/docs` during local development.

## Database configuration

SQLite remains the default for local development. To use PostgreSQL, install the standard requirements and set `IILP_DATABASE_URL` to a PostgreSQL connection URL held in the deployment secret store:

```bash
IILP_DATABASE_URL=postgresql://USER:PASSWORD@DB_HOST:5432/DB_NAME
```

The service creates its PostgreSQL tables and indexes at startup and records ordered schema migrations in `schema_migrations` (baseline version 1; current migration version 6 includes the alert lifecycle and notification outbox). PostgreSQL uses `psycopg` 3 and dictionary rows. Do not commit the connection URL or put it in client-side configuration. Require TLS for remote database connections, restrict network access to the gateway, use a dedicated least-privilege database role, and enable managed backups and point-in-time recovery. Existing SQLite data is not automatically copied to PostgreSQL; use a separately tested export/import procedure before cutover.

The delivery worker uses PostgreSQL row-level locking with `FOR UPDATE SKIP LOCKED` so multiple workers can claim different jobs without competing for the same row. SQLite continues to use `BEGIN IMMEDIATE`.

## API

- `GET /health` — health check.
- `POST /api/iilp/v1/partners` — administrator registers a partner and receives its token once; optional `rate_limit_per_minute` (default 60) and `daily_quota` (default 10000) settings can be supplied.
- `GET /api/iilp/v1/partners` — administrator lists partner metadata (never token values).
- `GET /api/iilp/v1/audit` — administrator reads security and operational audit metadata.
- `GET /api/iilp/v1/delivery-jobs` — administrator inspects the durable delivery outbox (filter with `?status=pending|processing|delivered|failed`).
- `GET /api/iilp/v1/operations/metrics` — administrator receives queue totals, per-destination delivery/failure counts and success rates, retry-exhaustion totals, 24-hour completion rates, worker heartbeat data and evaluated operational alerts.
- `POST /api/iilp/v1/operations/alerts/synchronize` — administrator records alert firing/resolution transitions and enqueues one notification per configured channel; `GET /api/iilp/v1/operations/alerts` reports alert lifecycle and notification delivery state.
- `POST /api/iilp/v1/operations/alert-notifications/{job_id}/retry` — administrator requeues only a permanently failed notification and resets its attempt budget.
- `POST /api/iilp/v1/partners/{partner_id}/destinations` and `GET` on the same path — administrators configure and inspect destination/message-type allowlists.
- `delivery_worker.py` — leases ready jobs, calls an explicitly configured adapter, records acknowledgements, and retries failures with capped exponential backoff.
- `POST /api/iilp/v1/partners/{partner_id}/revoke` — administrator revokes a partner token.
- `POST /api/iilp/v1/partner/messages` — partner submits a message.
- `GET /api/iilp/v1/partner/messages` — partner retrieves only its own messages.

Administrator routes require `Authorization: Bearer <IILP_ADMIN_KEY>`. Partner routes require the one-time partner token in the same header. Message submission also requires `X-IILP-Timestamp` (Unix seconds), `X-IILP-Nonce` (a fresh random value of 16–128 URL-safe characters), and `X-IILP-Signature` (HMAC-SHA256 hex). Sign the exact raw request body using `timestamp + newline + nonce + newline + raw_body`; the partner API token is the HMAC key. The gateway validates the timestamp window, compares signatures in constant time, and stores each nonce per partner to prevent replay. Never log or expose partner tokens.

## HTTPS delivery adapter

The repository includes `https_adapter.py`, a synchronous adapter function for the existing worker. Configure the worker with:

```bash
IILP_DELIVERY_ADAPTER=https_adapter:send_delivery
IILP_DESTINATION_ENDPOINTS='{"demo-receiver":"https://receiver.example.com/iilp/messages"}'
IILP_ALLOWED_DESTINATION_HOSTS=receiver.example.com
IILP_DESTINATION_BEARER_TOKENS='{"demo-receiver":"load-this-from-your-secret-manager"}'
IILP_DELIVERY_HTTP_TIMEOUT_SECONDS=10
```

Use the real endpoint and credentials only after provider approval. Endpoint URLs, exact hostname allowlists and bearer credentials are trusted deployment configuration; partner message bodies cannot set or override them. Store bearer tokens in the deployment secret manager and inject them at runtime. Do not put real secrets in shell history, source control, test fixtures or logs.

The adapter requires HTTPS on port 443, rejects URL user-info and fragments, checks the exact hostname allowlist, resolves the hostname and rejects non-public IP addresses, then connects to a validated IP while retaining hostname-based TLS certificate verification. It does not follow redirects. Requests have a bounded timeout and stable idempotency key derived from partner ID and IILP message ID. A response is accepted only when it is 2xx JSON containing the exact submitted `messageId` and a status of `accepted` or `delivered`. A provider's `accepted` acknowledgement means accepted by that provider, not proof of final settlement or business completion.

Run the worker only after configuring an approved adapter and provider contract:

```bash
python delivery_worker.py
```

The adapter tests cover hostname allowlisting, private-address rejection, redirect rejection, stable idempotency, bearer authentication and acknowledgement correlation. Transport-level tests also verify that sockets connect to the validated IP while TLS uses the original hostname for certificate verification, that failed TLS setup closes the raw socket, that request paths and query strings are preserved, and that oversized responses are rejected. The transport suite also starts a local TLS receiver with a short-lived self-signed test certificate. It verifies a real TLS handshake and HTTP acknowledgement when the certificate SAN matches the requested hostname, and confirms that a trusted certificate for a different hostname is rejected. The test routes a documentation-only public test IP to loopback inside the test process and substitutes an ephemeral port; production defaults remain fixed to port 443 and reject non-public DNS answers. This is local transport evidence, not a provider sandbox or production-network test. The gateway suite exercises the complete IILP API enqueue → worker claim → HTTPS adapter → receiver acknowledgement → delivered-state cycle using both a contract stub and a local TLS receiver. It also covers hostname-verification failure, simulated transport timeout, connection refusal, malformed/mismatched acknowledgements, retry exhaustion and successful delivery after receiver recovery. Adapter-level tests verify timeout/refusal errors close their connections. Failed attempts use the worker's capped exponential backoff; exhausted jobs become `failed` and require an authenticated operator retry. Test-only address/port routing does not alter production destination validation. These tests do not establish a live provider connection; provider-controlled sandbox testing remains mandatory. Operational alerts use a separate durable notification outbox. Configure an HTTPS webhook with `IILP_ALERT_WEBHOOK_URL` and `IILP_ALERT_ALLOWED_WEBHOOK_HOSTS`, optionally `IILP_ALERT_WEBHOOK_BEARER_TOKEN`, or configure SMTP with `IILP_ALERT_SMTP_HOST`, `IILP_ALERT_EMAIL_FROM` and `IILP_ALERT_EMAIL_TO` (plus optional credentials). Run `python alert_dispatcher.py` as a supervised process; it periodically evaluates the alert rules, records firing and resolution transitions, and drains the notification outbox. The authenticated alert synchronization endpoint can force an immediate state refresh; each transition is deduplicated by alert code, transition version and channel. Webhooks receive a stable `Idempotency-Key`; failed sends retry with capped backoff and stale claims can be recovered. Email delivery is at-least-once across process crashes because SMTP has no universal idempotency contract. Notification content contains alert metadata only, never message payloads or provider credentials. Before production, test the adapter against a provider-controlled sandbox and confirm the provider's idempotency and acknowledgement semantics. PostgreSQL support and the full integration suite still require successful CI and live PostgreSQL validation. This is not production-certified financial infrastructure and does not establish live bank, mobile-money or Stanbic connectivity.
