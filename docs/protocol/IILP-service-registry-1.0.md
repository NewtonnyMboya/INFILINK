# IILP Global Service Registry 1.0

**Status:** Initial implementation profile  
**Database migration:** 7 (`governed_iilp_service_registry`)

## Purpose

The registry maps governed IILP logical addresses to verified service identities. It does not publish physical URLs, IP addresses, ports, credentials, or routing overrides. The registry is a control-plane directory; the gateway's existing destination policy and trusted deployment configuration remain responsible for actual delivery.

## Registration

A registered, active partner submits `POST /api/iilp/v1/partner/services` using its bearer token and the standard IILP HMAC request headers (`X-IILP-Timestamp`, `X-IILP-Nonce`, and `X-IILP-Signature`). The signature covers the exact raw JSON request body using the existing timestamp/newline/nonce/newline/body canonical form.

The request contains `logical_address`, `service_name`, `service_type`, and a unique list of supported `protocol_versions` (major.minor). The address must use the `iilp://` scheme and the logical-address grammar. HTTP(S) URLs, ports, query strings, fragments, whitespace, backslashes, and dot path segments are rejected.

A successful registration creates a globally unique service identifier and a `pending` record associated with the authenticated partner. A partner cannot assert another partner's identity in the request. Duplicate logical addresses are rejected. A pending service is not discoverable.

## Verification and lifecycle

Ownership and control of the claimed namespace/endpoint are not proven by possession of a partner API token alone. An operator must complete an out-of-band ownership and endpoint-control review before activation. The initial release exposes explicit operator actions:

- `POST /api/iilp/v1/registry/services/{service_id}/activate`
- `POST /api/iilp/v1/registry/services/{service_id}/suspend`
- `POST /api/iilp/v1/registry/services/{service_id}/retire`

All actions require the administrator bearer credential and are audited. Activation records an operator verification timestamp and identity marker. Suspended and retired services are not resolvable. Retired records cannot be reactivated. The initial implementation deliberately does not automate domain-control verification; that requires a later challenge/response workflow and a documented trust policy.

## Discovery

An authenticated partner resolves a logical address using:

`GET /api/iilp/v1/registry/resolve?address=<URL-encoded-iilp-address>`

Only `active` records are returned. The response contains logical identity, owning partner, service metadata, supported protocol versions, and verification timestamp. It never returns physical network endpoints. Unknown, pending, suspended, and retired services return the same not-found response to avoid exposing lifecycle state to unauthorized callers.

Operators can inspect records with `GET /api/iilp/v1/registry/services`, optionally filtering by `status` and limiting results. This endpoint requires administrator authentication.

## Storage and operations

Migration 7 creates `iilp_services` with unique service ID and logical address, partner ownership foreign key, service metadata, JSON-encoded protocol versions, lifecycle status, and verification audit fields. The migration is forward-only and runs through the existing ordered migration registry for SQLite and PostgreSQL.

The service registry does not yet implement DNS publication, decentralized consensus, public unauthenticated resolution, automatic endpoint health checks, or cross-operator federation. Those are separate milestones. Service resolution is a logical directory lookup and must never be treated as proof that a downstream business action succeeded.
