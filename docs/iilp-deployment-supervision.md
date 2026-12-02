# IILP production deployment and supervision

## Service topology

`services/iilp-gateway/compose.production.yaml` runs three separate containers from the gateway image:

- `gateway`: FastAPI/uvicorn API; process liveness is `/health`, database/schema readiness is `/ready`.
- `delivery-worker`: transactional outbox consumer; health check requires its configured worker ID to have a fresh `running` row in `worker_heartbeats`.
- `alert-dispatcher`: operational alert evaluator and notification-outbox consumer; health check verifies its process is present and it can query the configured database.

The manifest requires PostgreSQL through `IILP_DATABASE_URL`. SQLite remains for local development and is not appropriate for this multi-container production topology. The gateway binds to loopback by default; put a TLS-terminating reverse proxy in front of port 8080. The application protocol remains `iilp://`; HTTPS is used for transport and approved delivery endpoints.

## Secure runtime configuration

1. Provision a private PostgreSQL database with TLS certificate verification, automated backups and point-in-time recovery.
2. Create a dedicated application role. Current startup migrations require DDL privileges; production approval must explicitly account for that until migration and runtime identities are separated.
3. Copy `services/iilp-gateway/production.env.example` to `/etc/infilink/iilp-gateway.env`.
4. Populate a unique high-entropy `IILP_ADMIN_KEY` and independent `IILP_TOKEN_PEPPER`; use a PostgreSQL URL with `sslmode=verify-full` and URL-encoded credentials.
5. Keep endpoint URLs, host allowlists, provider bearer tokens, SMTP credentials and alert webhook credentials empty until security/provider review authorizes them. Never put real values in Git.
6. Set the runtime file owner to `root:root` and permissions to `0600`. Restrict access to the Docker daemon/socket: Compose passes env-file values into container environments, where privileged Docker administrators can inspect them. Prefer managed secret injection when available.

Example setup and launch (run from `services/iilp-gateway`):

```sh
sudo install -d -m 0750 /etc/infilink
sudo install -o root -g root -m 0600 production.env.example /etc/infilink/iilp-gateway.env
sudoedit /etc/infilink/iilp-gateway.env
sudo docker compose --env-file /etc/infilink/iilp-gateway.env -f compose.production.yaml config --quiet
sudo docker compose --env-file /etc/infilink/iilp-gateway.env -f compose.production.yaml up -d --build
sudo docker compose -f compose.production.yaml ps
sudo docker compose -f compose.production.yaml logs --tail=100 gateway delivery-worker alert-dispatcher
```

## Restart and health behavior

All services use `restart: unless-stopped`, graceful stop windows, bounded CPU/memory, bounded JSON logs, non-root UID/GID, read-only root filesystems, `tmpfs` for `/tmp`, dropped Linux capabilities and `no-new-privileges`.

- Gateway health check calls `/ready`; reverse proxies should route only when readiness is healthy. `/health` alone does not prove database availability.
- Delivery worker health check verifies the named worker heartbeat is `running` and newer than 45 seconds.
- Alert dispatcher health check verifies the dispatcher process exists and can execute a database query. It does not prove an external email/webhook provider accepted a notification.
- `depends_on: service_healthy` gates initial worker/dispatcher startup on gateway readiness.
- Compose restart policies restart containers after process exit. **Docker Compose does not restart a container solely because its health status becomes `unhealthy`.** Monitor health states and alert operators; if automatic unhealthy-container replacement is required, use an orchestrator or host supervisor with an explicit remediation policy. Health checks do not replace external monitoring.

## Verification and release gates

Before production traffic:

- Run `docker compose ... config --quiet`, build the image, and inspect all three container health states.
- Confirm `/health` and `/ready`, worker heartbeat freshness, dispatcher database access, restart recovery and graceful SIGTERM handling.
- Require green SQLite and PostgreSQL CI; verify migration v6 and concurrent outbox/notification claims on PostgreSQL.
- Exercise approved HTTPS destination delivery and at least one alert channel against provider-controlled sandboxes.
- Verify database backup restoration, operator access, secret rotation, monitoring, incident response and rollback.

A healthy container or API does not establish downstream delivery, live bank connectivity or production certification. Do not enable financial/provider integrations until their contracts, credentials, sandbox tests and approvals are complete.


## Android / Termux + Debian PRoot native runtime

The Android development environment does not provide the Docker device cgroup or a systemd init process required by the Compose deployment above. For local development on that environment, the repository includes a separate native supervisor:

```sh
scripts/iilp-gateway.sh start
scripts/iilp-gateway.sh status
scripts/iilp-gateway.sh health
scripts/iilp-gateway.sh logs
scripts/iilp-gateway.sh stop
```

The controller runs the FastAPI gateway as `app:app` on loopback port 8100, checks both `/health` and `/ready`, and restarts a child process after a non-zero exit with bounded exponential backoff. Nginx can proxy `/iilp/` to the gateway. The runtime configuration is stored outside source control at `runtime/iilp-gateway.env`; it must remain mode `0600` or `0400`. The generated administrator key and token pepper are independent random secrets.

The local PostgreSQL instance uses a dedicated `iilp_gateway` database and the non-superuser `iilp_gateway_runtime` role. It is separate from the INFILINK identity database named `infilink`. The Android/PRoot configuration connects through the Termux Unix-domain socket; the current PostgreSQL host rules reject TCP connections. Do not change those rules to expose this development database.

The delivery worker remains disabled until an approved local delivery adapter or complete federation mTLS configuration is supplied. The built-in INFILINK alert receiver is `POST /api/iilp/v1/webhooks/alerts`. It authenticates `X-INFILINK-Timestamp`, `X-INFILINK-Nonce`, `Idempotency-Key` and `X-INFILINK-Signature` using HMAC-SHA256 over `timestamp\nnonce\nidempotency-key\nraw-body`; timestamps are limited to the configured clock-skew window, nonces are single-use, and idempotency receipts are stored in `alert_webhook_receipts`. Configure `IILP_ALERT_RECEIVER_SECRET` and `IILP_ALERT_WEBHOOK_SIGNING_SECRET` to the same independent random secret in the protected runtime file. Keep the URL on HTTPS port 443 and allowlist only its exact hostname.

The alert dispatcher is enabled in the current local test runtime only after a successful signed live delivery through the receiver; the firing and resolved test notifications were both persisted as delivered. The current public ingress is a Cloudflare Quick Tunnel, whose generated hostname is temporary and has no uptime guarantee. Its URL is kept only in the ignored, mode-0600 runtime file. If the tunnel process stops or its URL changes, outbound notifications will fail until a new stable HTTPS destination is configured and tested. For durable operation, replace the Quick Tunnel with a named Cloudflare Tunnel on a domain you control and supervise that tunnel separately. Do not treat this temporary endpoint as production-grade availability.

This native controller is a local PRoot development aid, not a replacement for the hardened production Compose deployment, a host init system, or an Android boot service. It supervises processes while the controller's environment is running; it does not automatically start after an Android reboot or when Android terminates Termux. Start it again after reopening the Debian environment. Production still requires TLS-verified PostgreSQL, managed secrets, backups/PITR, external monitoring and provider-controlled acceptance testing.
