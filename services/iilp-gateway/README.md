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

Run the SQLite suite with pytest -q tests/test_gateway.py. The dedicated GitHub Actions workflow .github/workflows/iilp-postgres.yml runs real PostgreSQL 16 integration tests. To run them locally, set IILP_TEST_POSTGRES_URL to a disposable PostgreSQL database whose name ends in _test and run pytest -q tests/test_postgres_integration.py; the fixture rejects other database names. Never point it at production. With IILP_TEST_POSTGRES_URL set, pytest -q tests runs the complete SQLite and PostgreSQL suite. The independent-gateway worker recovery test additionally requires IILP_TEST_POSTGRES_PEER_URL pointing to a second disposable *_test database; it creates isolated schemas, runs East as a separate mTLS Uvicorn process, verifies West records a retry while East is down, then verifies a successful retry and the durable East inbox row. It also kills West’s worker immediately after East commits an accepted message but before West records the acknowledgement, waits for the lease to expire, then confirms a fresh worker retries safely: West marks the job delivered and East still has exactly one inbox record. Set both variables to run the complete cross-gateway suite.

OpenAPI docs are available at `/docs` during local development.

## Database configuration

SQLite remains the default for local development. To use PostgreSQL, install the standard requirements and set `IILP_DATABASE_URL` to a PostgreSQL connection URL held in the deployment secret store:

```bash
IILP_DATABASE_URL=postgresql://USER:PASSWORD@DB_HOST:5432/DB_NAME
```

The service creates and migrates its PostgreSQL schema at startup using an ordered, forward-only migration registry. Versions 1–12 establish the baseline schema, delivery-job leases and fencing, worker heartbeats, partner destination policies, durable alert notifications, governed service registration, federation peers and replay protection, durable federation inbox, logical-service route bindings, message route metadata and the authenticated alert receiver. Version 13 adds the versioned Ed25519-signed global naming registry; version 14 adds authenticated inbound peer liveness; version 15 persists outbound federation probe status and latency. Because migrations currently run at startup, the database role needs DDL privileges; split migration execution from the runtime identity before claiming a DML-only least-privilege deployment.

The delivery worker uses PostgreSQL row-level locking with `FOR UPDATE SKIP LOCKED` so multiple workers can claim different jobs without competing for the same row. SQLite continues to use `BEGIN IMMEDIATE`.

## API

- `GET /health` — health check.
- `POST /api/iilp/v1/partners` — administrator registers a partner and receives its token once; optional `rate_limit_per_minute` (default 60) and `daily_quota` (default 10000) settings can be supplied.
- `GET /api/iilp/v1/partners` — administrator lists partner metadata (never token values).
- `GET /api/iilp/v1/audit` — administrator reads security and operational audit metadata.
- `GET /api/iilp/v1/delivery-jobs` — administrator inspects the durable delivery outbox (filter with `?status=pending|processing|delivered|failed`).
- `GET /api/iilp/v1/operations/metrics` — administrator receives queue totals, per-destination delivery/failure counts and success rates, retry-exhaustion totals, 24-hour completion rates, worker heartbeat data, federation peer/inbox/route/queue metrics, authenticated peer liveness, outbound mTLS client-certificate expiry, and evaluated operational alerts. A critical `federation_route_peer_unavailable` alert fires when an active federated route points to a peer that is not active. Active peers are considered live only after a valid signed request; stale peers raise `federation_peer_stale` after `IILP_ALERT_PEER_STALE_SECONDS` (default 300). The configured outbound client certificate is checked using `IILP_FEDERATION_CLIENT_CERT_FILE`; warning and critical thresholds default to 30 and 7 days (`IILP_ALERT_CERT_WARNING_DAYS`, `IILP_ALERT_CERT_CRITICAL_DAYS`). Missing certificate configuration is reported as `not_configured`, not treated as a live certificate. All alert lifecycle transitions use the existing durable notification outbox.
- `POST /api/iilp/v1/webhooks/alerts` — dedicated INFILINK alert receiver; requires HMAC-SHA256 over `timestamp\nnonce\nidempotency-key\nraw-body` using `IILP_ALERT_RECEIVER_SECRET`, a five-minute timestamp window, unique nonce, and idempotency key. The outbound dispatcher signs requests with `IILP_ALERT_WEBHOOK_SIGNING_SECRET`; for the built-in receiver, set both secrets to the same randomly generated value in the protected environment file. Accepted receipts are stored in PostgreSQL/SQLite; identical retries are acknowledged without creating a second receipt.
- `POST /api/iilp/v1/operations/alerts/synchronize` — administrator records alert firing/resolution transitions and enqueues one notification per configured channel; `GET /api/iilp/v1/operations/alerts` reports alert lifecycle and notification delivery state.
- `POST /api/iilp/v1/operations/alert-notifications/{job_id}/retry` — administrator requeues only a permanently failed notification and resets its attempt budget.
- `POST /api/iilp/v1/partners/{partner_id}/destinations` and `GET` on the same path — administrators configure and inspect destination/message-type allowlists.
- `delivery_worker.py` — leases ready jobs, calls an explicitly configured adapter, records acknowledgements, and retries failures with capped exponential backoff.
- `POST /api/iilp/v1/partners/{partner_id}/revoke` — administrator revokes a partner token.
- `POST /api/iilp/v1/federation/peers` — administrator issues a one-time gateway credential; the peer starts pending.
- `GET /api/iilp/v1/federation/peers` — administrator lists gateway peer metadata without credentials.
- `POST /api/iilp/v1/federation/peers/{gateway_id}/activate|revoke` — operator-controlled federation trust lifecycle with audit records; revoked peers cannot be reactivated.
- `POST /api/iilp/v1/federation/handshake` — active peer proves possession of its credential with a timestamped HMAC-SHA256 request signature and single-use nonce.
- `POST /api/iilp/v1/federation/messages` — active peer sends a signed message to the durable federation inbox; repeated message IDs with identical content are acknowledged idempotently.
- `GET /api/iilp/v1/federation/messages` — administrator inspects received federated messages.
- `POST /api/iilp/v1/partner/messages` — partner submits a message.
- `POST /api/iilp/v1/partner/services` — signed partner registration of a logical IILP service; registrations remain pending until operator verification.
- `GET /api/iilp/v1/registry/resolve?address=...` — authenticated lookup of active logical services; never returns physical endpoints.
- `GET /api/iilp/v1/registry/keys` — publishes the current Ed25519 verification key for out-of-band pinning; clients must not trust this endpoint as their sole trust source.
- `POST /api/iilp/v1/registry/services/{service_id}/renew` and `/revoke` — renews a signed record or retires the name with a signed lifecycle record.
- `GET /api/iilp/v1/registry/services` — administrator registry inspection, optionally filtered by status.
- `POST /api/iilp/v1/registry/services/{service_id}/activate|suspend|retire` — administrator-controlled service lifecycle actions, all audited.
- `GET /api/iilp/v1/partner/messages` — partner retrieves only its own messages.

Administrator routes require `Authorization: Bearer <IILP_ADMIN_KEY>`. Partner routes require the one-time partner token in the same header. Message submission also requires `X-IILP-Timestamp` (Unix seconds), `X-IILP-Nonce` (a fresh random value of 16–128 URL-safe characters), and `X-IILP-Signature` (HMAC-SHA256 hex). Sign the exact raw request body using `timestamp + newline + nonce + newline + raw_body`; the partner API token is the HMAC key. The gateway validates the timestamp window, compares signatures in constant time, and stores each nonce per partner to prevent replay. Never log or expose partner tokens.

## Global IILP naming and signed registry

IILP v1 names use `iilp://infilink/{name}[.{ISO-3166-1-alpha-2}][/path...]`. The country suffix is optional: omitting it selects the global namespace; adding a valid suffix such as `.ke` explicitly selects Kenya scope. The gateway never guesses a country from IP address, device location or network routing. Names are canonicalized to lowercase ASCII, reserved labels and malformed path segments are rejected, and the identifier is not a DNS hostname or a physical endpoint. Resolution remains an authenticated registry operation carried over the existing HTTPS infrastructure; this namespace does not bypass the public internet, DNS, routing, TLS or network operators.

New-namespace service registrations remain pending until operator ownership/control verification and activation. Activation, suspension, retirement and renewal produce versioned Ed25519-signed registry records. Configure `IILP_REGISTRY_SIGNING_PRIVATE_KEY` with a base64-encoded 32-byte Ed25519 private seed and `IILP_REGISTRY_SIGNING_KEY_ID` with a stable key identifier in protected runtime secrets. Do not place the private key in source control, client configuration or logs. Clients must provision `IILP_REGISTRY_TRUSTED_PUBLIC_KEYS` as a JSON key-id-to-base64-public-key map through an independent trusted channel and verify the resolver envelope with `registry_client.verify_signed_registry_record`; the public key included in a resolver response is informational and must not be trusted by itself. For key rotation, distribute and pin the new public key before switching the signer, maintain an overlap keyring on clients, then retire the old key only after the transition window.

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


## Gateway federation (Phase 3)

Normative protocol details are in [IILP Gateway Federation 1.0](../../docs/protocol/IILP-gateway-federation-1.0.md).

Set a stable, unique `IILP_GATEWAY_ID` for each deployment. An administrator registers a remote gateway through `/api/iilp/v1/federation/peers`; its generated credential is returned once and stored only as a keyed digest. A new peer remains `pending` until an operator independently verifies its identity and activates it. The remote gateway then calls `/api/iilp/v1/federation/handshake` with `Authorization: Bearer <peer-token>`, `X-IILP-Timestamp`, `X-IILP-Nonce` and `X-IILP-Signature`. The signature covers the exact raw body as `timestamp + newline + nonce + newline + raw_body`, keyed by the one-time-issued peer token. Nonces are unique per gateway and expired nonce records are pruned. Handshake payloads are constrained to the expected gateway identity and protocol version. Revocation takes effect immediately for subsequent handshakes and is audited. The handshake establishes authenticated peer identity only; it does not yet implement message relay, route exchange, automated certificate enrollment or key rotation.

**Transport security requirement:** deploy federation endpoints only behind TLS with mutual TLS (mTLS), using certificates issued by an operator-controlled CA, verified client identities, certificate expiry monitoring and revocation. Configure the reverse proxy to reject clients without a trusted client certificate and to pass no client-supplied identity headers through as trusted identity. The application HMAC layer is defense in depth and replay protection; it is not a replacement for mTLS. The repository change does not provision certificates or enable mTLS automatically. Do not activate a peer until its out-of-band identity and certificate fingerprint have been verified.


### Federated message delivery

Normative message-envelope and idempotency details are in [IILP Federated Messaging 1.0](../../docs/protocol/IILP-federated-messaging-1.0.md).

Federation operational deployment and acceptance procedures are documented in `deploy/FEDERATION-OPERATIONS.md` and `deploy/FEDERATION-ACCEPTANCE.md`. Run the process-boundary and two-database recovery tests before staging promotion.

To route a partner message to a remote gateway, an administrator must first register and activate that remote gateway as a federation peer, bind the logical service route to that peer, and authorize the route's destination key for the submitting partner. Configure `IILP_DELIVERY_ADAPTER` with the approved local adapter (for example `https_adapter:send_delivery`); the route-aware worker dispatches `federated` jobs through the built-in federation adapter automatically. Supply `IILP_GATEWAY_ID`, `IILP_FEDERATION_ENDPOINTS` (JSON map of gateway ID to HTTPS origin), `IILP_FEDERATION_PEER_TOKENS` (JSON map of gateway ID to the credential issued by the remote gateway), `IILP_FEDERATION_CA_FILE`, `IILP_FEDERATION_CLIENT_CERT_FILE` and `IILP_FEDERATION_CLIENT_KEY_FILE` through the secret/configuration manager. The adapter requires mTLS material, validates public DNS answers, pins the TCP connection to a validated address while preserving TLS hostname verification, signs the exact request bytes with HMAC-SHA256, and validates the remote message acknowledgement. Do not put credentials or private keys in source control or shell history.

The receiving gateway authenticates the sending peer, verifies its signed request and replay nonce, validates the source identity and timestamp, and persists the message in `federation_inbox`. `(source_gateway_id, message_id)` is unique. A retry with identical content receives an accepted duplicate acknowledgement; reuse of the same identifier with different content returns HTTP 409. Operators can inspect the inbox through the authenticated endpoint. This inbox is a durable receipt boundary, not an automatic dispatch to a local partner or bank adapter; downstream application routing, authorization and settlement workflows require their own explicit integration. End-to-end cross-gateway production delivery still requires deployment mTLS configuration and a two-gateway acceptance test.


## Governed service routing (Phase 5)

Logical service registration and gateway peer trust do not automatically authorize traffic. Administrators create an explicit route binding with `POST /api/iilp/v1/registry/routes`, supplying `service_id`, `destination_key`, and optionally `target_gateway_id`. Omit `target_gateway_id` for a local downstream adapter; set it to an already-active federation peer for a federated route. New or changed bindings always return to `pending`. Activate or suspend a binding through `POST /api/iilp/v1/registry/routes/{service_id}/activate|suspend`; route activation rechecks that the service and, when applicable, peer remain active. `GET /api/iilp/v1/registry/routes` is administrator-only.

Authenticated partners request an authorization decision with `POST /api/iilp/v1/routing/plan` and `{ "logical_address": "iilp://payments.example/payments", "message_type": "invoice.created" }`. The gateway requires an active service, active route, active target peer for federated routes, and an enabled partner-specific destination policy allowing the route's `destination_key` and message type. The response identifies `local` or `federated` routing without exposing physical endpoints. Every decision is audited. The message submission endpoint also accepts `logicalAddress` and rechecks the active service, route, peer and partner destination policy in the same transaction that persists the outbox job. Migration 11 stores the selected logical address and route kind. The delivery worker dispatches local and federated jobs through the route-aware adapter, applies bounded retries and lease fencing, and exposes partner-scoped status at `GET /api/iilp/v1/partner/messages/{message_id}/status`. See [IILP Federated Service Execution and Delivery 1.0](../../docs/protocol/IILP-federated-service-execution-1.0.md). A federated inbox acknowledgement confirms durable remote receipt only; production business completion still requires the receiving service adapter, provisioned mTLS and a two-gateway acceptance test.

### Outbound federation peer monitoring

The optional `federation-probe-worker` performs periodic outbound mTLS handshakes with active peers, validates the remote gateway identity and signed-handshake capability, and persists probe status, latency and a worker heartbeat. Configure `IILP_FEDERATION_ENDPOINTS`, `IILP_FEDERATION_PEER_TOKENS`, `IILP_GATEWAY_ID`, `IILP_FEDERATION_CA_FILE`, `IILP_FEDERATION_CLIENT_CERT_FILE` and `IILP_FEDERATION_CLIENT_KEY_FILE` in the worker-only protected runtime environment. Set `IILP_FEDERATION_TLS_DIR` to the read-only mounted certificate directory and optionally adjust `IILP_FEDERATION_PROBE_INTERVAL_SECONDS` (15–3600 seconds; default 60). The Compose health check requires a fresh `running` heartbeat, not just database connectivity. Probe tests mock the remote handshake; they do not replace a live two-gateway mTLS acceptance test. Do not enable the worker until reciprocal endpoints, trust material and credentials are provisioned.

### Independent federation deployment operations

Before staging promotion, run `deploy/preflight-federation-pair.py` with both gateway runtime files, worker-only federation files, TLS directories and server certificate/key pairs. It checks unique gateway IDs, separate PostgreSQL host/port/database tuples with `sslmode=verify-full`, reciprocal HTTPS peer origins, secret placeholders/strength, certificate chains/EKUs/SANs/expiry and private-key permissions. Copy `deploy/compose.env.example` to each host's protected Compose `.env`; it contains paths only. Database URLs, admin secrets and gateway IDs belong in the common runtime env file, while federation tokens and endpoints belong only in the worker env file. Validate with `docker compose -f compose.production.yaml config --quiet` before starting the stack.

Production deployment templates are provided in [`deploy/`](deploy/): a federation-only Nginx mTLS virtual host, a worker-only federation runtime environment example, a client-certificate preflight validator, and a two-gateway enrollment/rotation/revocation runbook. The Compose worker receives the outbound peer-token map and client private key; the gateway API and alert dispatcher do not receive those outbound federation secrets. Deploy each gateway with its own PostgreSQL database and unique runtime secrets. These templates do not provision a CA, DNS, hosts, PostgreSQL, or certificates automatically; complete the runbook and acceptance checks in the target infrastructure before enabling production federation.

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]