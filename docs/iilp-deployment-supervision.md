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
