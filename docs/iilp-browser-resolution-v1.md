# IILP Browser Resolution v1 — B2 Engineering Specification

Status: design contract; implementation and runtime verification are pending.

## Objective

Resolve canonical browser names of the form `iilp://infilink/<name>` through a registry controlled by the INFILINK IILP Gateway. The browser must not treat a syntactically valid name as a trusted destination.

## Resolution contract

- Input: one canonical name matching `^[a-z0-9][a-z0-9._-]{0,62}$`, normalized to lowercase.
- Successful output: `{ status: "resolved", canonical, destination, expires_at, registry_version }`.
- Non-success outcomes: `not_found`, `disabled`, `expired`, `revoked`, or `destination_rejected`. Do not disclose registry ownership or administrative metadata to anonymous callers.
- Resolution is read-only. It must never follow the destination, proxy page content, or execute scripts.
- Browser navigation stays disabled until the API response is successful and the client revalidates the returned destination.

## Registry data model

Add a forward-only gateway migration for `iilp_names`:

- `name` primary key, lowercase canonical label.
- `destination_url` HTTPS URL.
- `status` constrained to `active` or `revoked`.
- `created_at`, `updated_at`, nullable `expires_at`, nullable `revoked_at`.
- `owner_ref` optional opaque account/partner reference; never returned by public resolution.
- `registry_version` monotonically increasing integer.

Registry administration must use the existing gateway administrator authentication dependency. Creation and updates must be audited without logging secrets or full destination query strings. Revocation must take effect on the next resolution request.

## Destination safety policy

- Permit HTTPS only. Reject HTTP, credentials, non-default ports, fragments, and malformed hostnames.
- Reject IP-literal destinations unless the address is globally routable; reject loopback, private, link-local, multicast, reserved, unspecified, and metadata-service ranges.
- Resolve hostnames at registration and again at resolution; reject if any A/AAAA result is non-global. Bound DNS lookup time and result count.
- Never fetch destination content from the gateway. Never follow redirects in the resolver.
- The browser must revalidate the final URL immediately before opening it and must not allow a resolver response to override the canonical IILP name.
- Apply request size limits, per-IP rate limits at the edge, generic not-found responses, and privacy-safe Sentinel events.

This is a browser navigation resolver, not a proxy or a mechanism to bypass ISP routing, public DNS delegation, access controls, or applicable law. Public internet destinations still use ordinary internet connectivity.

## API surface

- `POST /api/iilp/v1/names` — administrator-only registration/upsert; strict schema; return no secret material.
- `GET /api/iilp/v1/names` — administrator-only paginated inventory with status and expiry.
- `POST /api/iilp/v1/names/{name}/revoke` — administrator-only immediate revocation.
- `GET /api/iilp/v1/resolve/{name}` — public, read-only resolution. Return only the canonical name, HTTPS destination, expiry, and registry version. Use generic 404 for unknown, revoked, disabled, or expired names.

## Browser integration

The dashboard and standalone browser must call the same same-origin server route. The browser client must:
1. parse and canonicalize the IILP URI;
2. request resolution with a short timeout;
3. verify the returned canonical name matches the requested name;
4. parse the returned destination again and enforce HTTPS/no credentials/no non-default port;
5. display the resolved hostname and require an explicit navigation action;
6. open the destination in a separate tab with `noopener,noreferrer`.

Do not place the gateway administrator key, partner API token, database URL, or signing secret in client-side code or browser storage. Do not use a privileged gateway secret as a public resolver credential.

## Required tests before enabling navigation

- valid name registration, lookup, update, expiry, revocation, and unknown-name handling;
- uppercase input canonicalization and invalid labels;
- administrator authentication on all write/list routes;
- anonymous read-only resolver cannot mutate registry data;
- reject HTTP, embedded credentials, non-default ports, fragments, localhost, private/link-local/reserved IPs, and hostnames resolving to any non-global address;
- reject DNS lookup failures and excessive DNS answers;
- generic response parity for unknown/revoked/expired names;
- resolver never performs outbound HTTP requests or follows redirects;
- browser rejects mismatched canonical names, malformed destinations, non-HTTPS results, and timed-out requests;
- confirm all routes work with both SQLite test databases and PostgreSQL migrations.

## Rollout gates

1. Migration and API tests pass in isolated SQLite and PostgreSQL CI.
2. Gateway readiness reports the new schema version.
3. Admin registration/revocation is verified using protected runtime credentials.
4. Sentinel records registration, resolution outcome, expiry, and revocation without recording destination query strings.
5. Browser integration is enabled behind `IILP_BROWSER_RESOLUTION_ENABLED=false` by default.
6. Only after a real registered test name passes end-to-end verification may the feature flag be enabled.

## Current implementation boundary

The browser foundation currently validates IILP URI syntax only. This document defines the B2 implementation contract; it does not claim that a resolver, registry, DNS service, or production domain has been provisioned.


## B3 same-origin browser integration

The web application exposes `GET /api/iilp/resolve/:name` as a same-origin, read-only relay to the configured `IILP_GATEWAY_URL`. It is gated by the server-only `IILP_BROWSER_RESOLUTION_ENABLED` environment variable, which defaults to false. The route accepts only HTTPS gateway URLs on the default port, does not forward administrator credentials, disables caching, rejects redirects, applies a short timeout, and returns only the canonical name and destination.

The browser client independently verifies that the returned canonical name matches the requested IILP name and that the destination is HTTPS, credential-free, and on the default port. It displays the destination hostname and waits for a separate user confirmation before opening it with `noopener,noreferrer`.

This is still direct browser navigation to the destination hostname. Gateway-side DNS validation cannot eliminate client-side DNS rebinding or later DNS changes; a future controlled browser network layer or proxy with pinned-address enforcement is required before claiming that class of risk is fully mitigated. Do not enable either resolver flag until TLS, rate limiting, registry ownership, Sentinel audit, and end-to-end tests have been verified.
