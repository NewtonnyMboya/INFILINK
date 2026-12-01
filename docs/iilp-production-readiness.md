# IILP production readiness and release gates

This document is the operational release checklist for the INFILINK IILP gateway. A healthy process or successful message-acceptance response is not evidence that the system is production-ready or that a downstream partner received a message.

## 1. Deployment topology

- Run the gateway on an INFILINK-controlled Linux VM or managed container host with a supported container runtime.
- Put a maintained reverse proxy or load balancer in front of the service and require TLS 1.2 or newer for all public traffic.
- Keep PostgreSQL on a private network. Permit connections only from the gateway and approved operators.
- Run the delivery worker as a separate supervised process with restart-on-failure and bounded resource limits.
- Keep administration endpoints behind a private network or strong operator access policy.
- Do not use an Android/Termux session as the always-on production host.

## 2. Required runtime configuration

Set these values through the host's secret/configuration manager, not source control:

- `IILP_ADMIN_KEY`: unique high-entropy administrator secret (at least 32 characters).
- `IILP_TOKEN_PEPPER`: separate high-entropy token-hashing pepper; never reuse the admin key.
- IILP_DATABASE_URL: PostgreSQL connection URL using TLS. Startup migrations currently require DDL privileges; split migration and runtime identities before production.
- `IILP_DELIVERY_ADAPTER`: approved Python module/function; the bundled adapter entry point is `https_adapter:send_delivery`.
- `IILP_DESTINATION_ENDPOINTS`: secret/config-managed JSON mapping of opaque destination keys to approved HTTPS endpoint URLs.
- `IILP_ALLOWED_DESTINATION_HOSTS`: comma-separated exact hostname allowlist for outbound destinations.
- `IILP_DESTINATION_BEARER_TOKENS`: optional secret-managed JSON mapping of destination keys to provider bearer credentials; never commit or log values.
- `IILP_DELIVERY_HTTP_TIMEOUT_SECONDS`: bounded outbound HTTPS timeout (1–60 seconds).
- `IILP_DELIVERY_MAX_ATTEMPTS`, `IILP_DELIVERY_LEASE_SECONDS`, and `IILP_DELIVERY_POLL_SECONDS`: reviewed retry and worker settings.
- `IILP_MAX_MESSAGE_BYTES` and `IILP_MAX_CLOCK_SKEW_SECONDS`: reviewed protocol limits.
- `IILP_ALERT_WEBHOOK_URL` and `IILP_ALERT_ALLOWED_WEBHOOK_HOSTS`: optional HTTPS alert receiver and exact hostname allowlist; `IILP_ALERT_WEBHOOK_BEARER_TOKEN` is optional and secret-managed.
- `IILP_ALERT_SMTP_HOST`, `IILP_ALERT_EMAIL_FROM`, `IILP_ALERT_EMAIL_TO`, and optional SMTP port/credentials/TLS settings: optional email channel.
- `IILP_ALERT_MAX_ATTEMPTS`, `IILP_ALERT_LEASE_SECONDS`, and `IILP_ALERT_DISPATCH_POLL_SECONDS`: notification retry and worker controls.

Do not expose the admin key, token pepper, partner tokens, or database URL to browser code, logs, telemetry, or support tickets. Rotate credentials through a documented, tested procedure.

## 3. Database and recovery gates

- Provision PostgreSQL with encryption in transit, private networking, automated backups and point-in-time recovery.
- Run the dedicated GitHub Actions PostgreSQL integration workflow against a disposable PostgreSQL 16 service. Its tests cover schema bootstrap, usage-counter UPSERT behavior, transaction rollback, concurrent increments, partner registration, signed message submission, nonce replay rejection, duplicate message rejection, partner-scoped retrieval, outbox enqueue, audit writes, daily quota enforcement and unique concurrent outbox claims.
- Exercise partner registration, token revocation, message insertion, duplicate rejection, nonce replay rejection, retrieval isolation, quotas and audit writes against PostgreSQL. The PostgreSQL suite also verifies alert migration v6, firing/resolution deduplication, and unique concurrent notification claims.
- Maintain a schema migration registry on both SQLite and PostgreSQL. Version 1 records adoption of the existing idempotently bootstrapped schema; version 2 adds explicit delivery-job lease expiry, and version 3 adds per-claim fencing tokens plus a lease-expiry lookup index, and version 4 adds a worker heartbeat registry, and version 5 adds partner-scoped destination/message-type policies, and version 6 adds durable alert lifecycle state and a deduplicated notification outbox. Delivery workers renew leases during long-running adapter calls; completion and retry updates are conditional on the current claim token, preventing an expired worker from overwriting a reclaimed job. The runner applies ordered forward migrations atomically, serializes PostgreSQL startup with an advisory transaction lock and SQLite startup with an immediate write transaction, and rejects version gaps or databases newer than the code. Migration failures must roll back DDL and registry updates. Startup migrations currently require DDL privileges on the configured role; split operator/migration credentials from the runtime database identity or explicitly approve this risk.
- Define and test a SQLite-to-PostgreSQL migration/export-import procedure if any local data must be retained. Do not assume the application migrates existing SQLite records automatically.
- Perform a restore into a separate database and verify row counts, foreign keys, message ownership and outbox consistency before release.
- Define recovery-point and recovery-time objectives and record the restore evidence.

## 4. Protocol and security gates

- Publish a versioned IILP envelope and compatibility policy; validate requests against the contract and reject unknown fields.
- Enforce authenticated partner identity independently of the envelope's informational `source` field.
- Require HMAC request signatures, bounded timestamps, one-time nonces, idempotent message IDs and partner-scoped reads.
- Use the database-backed atomic partner usage counters for shared fixed-window per-minute and daily quotas; the counters are shared across gateway replicas and the usage reservation is committed with message/outbox insertion. SQLite concurrency coverage exists, and PostgreSQL counter integration tests are now wired into GitHub Actions; require a successful PostgreSQL workflow run and full API-level concurrency coverage before running multiple production replicas.
- Enforce database-backed destination allowlists and message-type authorization per partner. Administrators configure opaque destination keys and allowed message types; inbound messages are rejected unless both match an enabled policy. Destination keys are not URLs, and the gateway does not treat client-supplied values as outbound network locations.
- Enforce request and response timeouts, connection limits, payload limits and safe error handling.
- Review audit event content and retention; never record credentials or full sensitive payloads.
- Complete dependency scanning, static analysis, secret scanning, penetration testing and an independent authorization/isolation review.

## 5. Delivery adapter gates

- The bundled `https_adapter.py` provides an HTTPS transport contract for the worker. It accepts only deployment-configured endpoint URLs keyed by opaque destination names, requires an exact hostname allowlist, resolves and rejects non-public IP addresses, pins the socket to a validated IP while verifying TLS against the original hostname, rejects redirects, and enforces a bounded timeout.
- Configure provider credentials outside source control using `IILP_DESTINATION_BEARER_TOKENS`; confirm the provider-specific authentication scheme before production use.
- Require each partner to have an enabled database destination policy and permitted message type before a message enters the outbox. Deployment endpoint configuration and partner authorization are separate controls; both must be correct.
- Require TLS certificate validation, provider-approved outbound authentication, strict timeouts and provider-side idempotency keys. The bundled adapter sends a stable `Idempotency-Key` derived from partner ID and IILP message ID.
- Treat delivery as successful only after a 2xx JSON provider acknowledgement with the exact IILP `messageId` and an allowed acknowledgement status (`accepted` or `delivered`). Distinguish provider acceptance from final business completion.
- Distinguish accepted, queued, delivered, rejected and permanently failed states in APIs and operator dashboards.
- Test provider timeouts, connection refusal, malformed or mismatched acknowledgements, transient errors, permanent errors, retry exhaustion, receiver recovery and worker restarts. SQLite regression tests cover simulated timeout/refusal and malformed acknowledgement retries, transition to `failed` at the configured attempt budget, and successful delivery after the receiver becomes available again. Adapter tests verify timeout and connection-refusal cleanup. These are controlled tests, not provider sandbox evidence.
- Adapter transport tests exercise pinned-IP connection selection, hostname-based TLS server-name verification, raw-socket cleanup after TLS setup failure, HTTP path/query preservation, response-size enforcement and connection closure. A local TLS receiver test additionally performs a real TLS handshake using a short-lived test certificate, accepts the matching hostname, and rejects a trusted certificate issued for a different hostname. The test-only routing shim maps a documentation-only public test IP to loopback and uses an ephemeral port; production configuration remains restricted to public addresses and port 443. This validates local TLS behavior, not a provider sandbox or production egress path.
- The SQLite gateway suite includes end-to-end tests from signed IILP submission through outbox claim and HTTPS adapter delivery to a local TLS receiver, then verifies the outbox reaches `delivered`. A separate negative-path test trusts the test certificate authority but presents a certificate for the wrong hostname; TLS verification fails, the receiver gets no HTTP request, and the worker records a retryable failure. The tests use test-only address/port routing and do not weaken production DNS or port restrictions. They are not evidence of provider connectivity; run a provider-controlled HTTPS sandbox test before enabling a destination. Verify heartbeat renewal, expired-lease recovery and stale-claim fencing on both database backends; use the stable IILP message/job ID as the downstream idempotency key to mitigate duplicate external sends after a worker crash.
- Do not mark a message delivered merely because it was accepted by the gateway or placed in the outbox.
- Obtain provider sandbox access, official API specifications and production approval before enabling bank, mobile-money or other financial adapters.

## 6. Observability and operations

- Export structured logs, request metrics, queue depth, oldest pending-job age, delivery latency, retry counts, authentication failures and database health. The admin-only operations metrics endpoint reports queue counts, oldest pending age, retry volume, retry-exhausted jobs, average delivery latency, 24-hour delivery outcomes, per-destination queue/delivery/failure counts and success rates, worker heartbeat records, and evaluated alerts. Alert thresholds are configurable with `IILP_ALERT_PENDING_AGE_SECONDS` (default 300), `IILP_ALERT_WORKER_STALE_SECONDS` (default 120), and `IILP_ALERT_MIN_SUCCESS_RATE` (default 0.95; evaluated after at least five completed jobs in the 24-hour window).
- Monitor worker heartbeat freshness against an operational threshold; a persisted `stopped` record is not a substitute for a live process monitor.
- Use `/health` for process liveness and `/ready` for database-backed readiness. Configure the orchestrator to stop routing traffic when readiness fails.
- Permit operators to requeue only permanently failed delivery jobs through the authenticated retry endpoint; the manual retry starts a fresh attempt budget and every action is recorded in the audit log.
- Alert on sustained 5xx responses, elevated 401/403/429 rates, queue growth, failed jobs, database exhaustion and backup failures.
- Run the separately supervised `alert_dispatcher.py` process. It periodically evaluates the same operational alert rules as the metrics endpoint, persists firing/resolution transitions and drains the notification outbox. The authenticated `POST /api/iilp/v1/operations/alerts/synchronize` endpoint can force an immediate state synchronization; inspect `GET /api/iilp/v1/operations/alerts` for notification status; administrators can requeue permanently failed notification jobs with `POST /api/iilp/v1/operations/alert-notifications/{job_id}/retry`. Configure webhook hostname allowlisting or SMTP TLS and credentials through the deployment secret manager. Webhook events carry a stable idempotency key; SMTP is at-least-once and may duplicate if the process crashes after provider acceptance but before acknowledgement is persisted.
- Configure log redaction, access controls, retention and time synchronization.
- Document operator access, incident response, credential rotation, partner suspension, backup restoration and deployment rollback.
- Test health checks, readiness checks, worker heartbeat freshness, operator retries and graceful shutdown for both gateway and worker. SIGTERM/SIGINT stop the worker from claiming additional jobs; an in-flight adapter call is allowed to finish, and forced termination relies on lease expiry and recovery.

## 7. Release decision

Production launch is blocked until every applicable gate above has an owner, test evidence and explicit approval. In particular, the current repository scaffold does not establish that a production PostgreSQL service has been validated, that shared rate limits are concurrency-safe, that a downstream delivery adapter exists, or that a financial provider is connected. Do not advertise live bank connectivity or end-to-end delivery until those capabilities have been implemented and verified.

## 8. First production validation sequence

1. Obtain a successful run of the new PostgreSQL GitHub Actions workflow and fix any PostgreSQL-specific failures.
2. Extend PostgreSQL integration coverage to concurrent outbox claims, partner revocation, rate-limit races and the remaining gateway operations.
3. Continue adding immutable, ordered forward migrations; test each schema change against fresh installs, repeat upgrades, legacy adoption and rollback/recovery on both database backends.
4. Run the bundled HTTPS adapter contract tests, then validate it against a provider-controlled sandbox. Confirm outbound egress controls, provider authentication, idempotency semantics, acknowledgement format and duplicate/retry behavior. The current automated tests mock the network boundary and do not prove live connectivity.
5. Add metrics, alerting, backup/restore evidence and deployment rollback.
6. Complete independent security review before onboarding live partners or financial providers.
