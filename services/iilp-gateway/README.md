# IILP Gateway service

This directory is reserved for the independently deployable IILP Gateway.

## Required API surface

- `GET /health` — liveness/readiness information; never disclose secrets.
- `POST /api/iilp/v1/partners` — administrator-only partner registration.
- `GET /api/iilp/v1/partners` — administrator-only partner listing.
- `POST /api/iilp/v1/partners/{partner_id}/revoke` — administrator-only revocation.
- `POST /api/iilp/v1/partner/messages` — authenticated partner message submission.
- `GET /api/iilp/v1/partner/messages` — authenticated, partner-scoped retrieval.

## Implementation requirements

Use persistent database storage and migrations; do not use in-memory storage for production messages. Store partner token hashes only. Derive sender identity from authentication, not request body. Enforce scopes, message limits, rate limits, timestamp checks and idempotency. Test valid/invalid credentials, cross-partner access, duplicate IDs, replay, revocation and oversized payloads.

No production implementation is included in this initial scaffold.
