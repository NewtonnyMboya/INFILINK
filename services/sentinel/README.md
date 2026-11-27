# INFILINK SENTINEL

Security and observability service for INFILINK Core, the IILP Gateway and approved partner integrations.

## Initial release
- Liveness endpoint: GET /health
- HMAC-SHA256 request verification: POST /v1/verify
- JSON Lines audit events with restrictive file permissions
- Basic process counters: GET /metrics
- Passive monitoring only; no automatic blocking or network scanning

## Run
Requires Python 3.10+; runtime uses only the Python standard library.

```bash
SENTINEL_HMAC_SECRET='replace-with-a-long-random-secret' python -m sentinel
```

Default bind is 127.0.0.1:8090. Do not expose directly to the public internet. Put behind HTTPS reverse proxy, firewall and rate limiting. Set SENTINEL_HOST=0.0.0.0 only in a controlled deployment with SENTINEL_ALLOW_PUBLIC_BIND=1.

## HMAC signing
The signature is lowercase hex HMAC-SHA256 over UTF-8 timestamp, a period, then the exact raw request body:
`HMAC_SHA256(secret, timestamp + "." + raw_body)`.

Headers: X-Sentinel-Timestamp (Unix seconds), X-Sentinel-Signature (hex digest). The default timestamp tolerance is 300 seconds.

HMAC authenticates integrity and possession of a shared secret; it does not encrypt traffic or grant application-level authorization.

## Status
Initial code scaffold only. Not deployed, not yet connected to live INFILINK/IILP services, and not a certified security product.

## IILP Gateway event integration

The gateway can forward allowlisted audit metadata to `POST /v1/events`. Configure the same independently generated secret in both services:

- Sentinel: `SENTINEL_IILP_GATEWAY_SECRET`
- IILP Gateway: `SENTINEL_IILP_GATEWAY_SECRET`
- IILP Gateway: `SENTINEL_EVENTS_URL=https://<internal-sentinel-host>`

The gateway reporter is best-effort with a two-second timeout: Sentinel outages do not fail gateway operations. Events are HMAC-SHA256 authenticated using the same timestamp-and-exact-body scheme as `/v1/verify`, plus a unique nonce. Sentinel accepts only defined event types and outcomes, records metadata only, and rejects reused nonces. Do not expose this endpoint publicly; use private networking or an authenticated TLS reverse proxy. Generate a dedicated random secret; do not reuse partner tokens, the gateway admin key, or the original verification secret.

This integration is an event-forwarding path in source code. It becomes live only after both services are deployed with matching secrets and the private endpoint URL configured.
