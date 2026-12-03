# INFILINK Browser Ecosystem v1

## Status
Architecture baseline for the integrated dashboard browser, standalone installable browser experience, and IILP address-aware browser. This document is a design contract, not evidence that a browser is deployed or that global internet routing exists.

## Product surfaces

1. **Dashboard browser** — authenticated route at `/browser` inside the INFILINK Next.js control plane. It reuses the existing Auth.js/Keycloak session and server-side authorization. It is the operator's embedded browsing workspace.
2. **Standalone browser** — installable web application/PWA using the same browser UI and API contracts, with its own entry point and no dashboard navigation dependency. A native Android WebView application is a later packaging target; the PWA must not be described as a native browser.
3. **IILP browser** — address-aware mode in both surfaces. It accepts `iilp://` identifiers and resolves them through an authenticated, policy-enforcing IILP resolver/gateway. It does not imply that arbitrary custom domains or global internet routes exist.

## Shared logical architecture

```text
Dashboard / Standalone PWA
          |
          v
Shared Browser UI + Navigation Controller
          |
          +---- HTTPS navigation -> system browser engine / safe external navigation
          |
          +---- iilp:// address -> authenticated server-side resolver
                                      |
                                      v
                               IILP Gateway / registry
                                      |
                             approved domain mapping
                                      |
                              authorized destination

Keycloak session -> server-side authorization
SENTINEL -> health, security events, audit and alerting
```

The browser client must never receive `IILP_ADMIN_KEY`, partner credentials, signing keys, or other gateway master secrets. All privileged resolver calls run server-side. The browser must distinguish an address being syntactically valid, resolved, authorized, reachable, and successfully loaded; these are separate states.

## Address and internet policy

- Support ordinary `https://` and `http://` URLs with HTTPS preferred. HTTP navigation must be visibly identified as insecure.
- Parse `iilp://infilink/<domain_name>` as an IILP logical address. The resolver returns a typed result containing canonical address, destination URL or service reference, policy decision, and expiry.
- Do not synthesize a public TLD, claim ownership of a global namespace, or imply that an `iilp://` address is resolvable on the public DNS. Public domain use requires a registered/delegated DNS name and an operational authoritative DNS service. Private IILP names remain resolvable only by clients configured to use the INFILINK resolver.
- IILP must not be used to bypass ISP controls, lawful restrictions, authentication, or network security controls. Public internet access still depends on ordinary network connectivity and authorized routing.
- Do not implement an open proxy, arbitrary URL fetch endpoint, unrestricted redirector, or server-side request forgery path. Resolver destinations must be registered, policy-checked, and protected against loopback, link-local, private-network and metadata-service targets unless explicitly allow-listed for internal service use.

## Security requirements

- Require a valid Keycloak-backed session for dashboard-only and private IILP destinations; define explicit public browsing policy separately.
- Enforce authorization on the server for every private resolution. UI visibility is not authorization.
- Apply strict URL parsing, scheme allow-lists, destination allow-lists, redirect revalidation, DNS rebinding defenses, timeouts, response-size limits and rate limits.
- Never place gateway admin credentials in `NEXT_PUBLIC_*`, browser storage, URLs, logs, or client-side JavaScript.
- Use CSP and secure HTTP-only cookies; apply CSRF protection to state-changing operations.
- Treat external pages as untrusted content. Do not inject scripts into pages or share dashboard session tokens with them.
- Record minimal, privacy-conscious audit events for private IILP resolution and policy denials. Avoid logging full query strings or sensitive page content.
- SENTINEL receives health/security telemetry, not browser passwords, cookies, page contents, or private browsing history.

## Implementation milestones

### B1 — Browser foundation (next implementation)
- Add a responsive `/browser` dashboard route with URL/address bar, tabs, back/forward/reload controls, bookmarks and clear navigation states.
- Build a shared browser shell that can be mounted by the dashboard and standalone entry point.
- Initially use safe external navigation for ordinary websites; do not promise iframe embedding because many sites block framing.
- Add PWA manifest/install metadata only after standalone routing and offline fallback are tested.
- Add an IILP address parser with unit tests. Resolver integration remains disabled until the server contract and allow-list are implemented.

### B2 — IILP resolver
- Specify and implement a server-only resolver API.
- Add registry-backed name ownership, mapping verification, TTL, revocation and audit events.
- Enforce destination policy and SSRF protections; test redirects, DNS changes, private IPs and metadata targets.
- Keep the gateway admin key exclusively in the runtime secret manager.

### B3 — Standalone and Android packaging
- Publish the PWA from the same codebase and verify installability on Android 9.
- Then package a native Android WebView shell only if a true independent browser application is required. Keep WebView debugging disabled in production, validate TLS, restrict file/content access, and expose only a narrow native bridge (or none).

### B4 — SENTINEL and production readiness
- Add service health, resolver latency/error metrics, rate-limit events and policy-denial alerts.
- Complete dependency/security review, accessibility checks, mobile tests, backup/recovery tests and production deployment review.

## Acceptance criteria for B1

- `/browser` renders on desktop and mobile and is protected by the intended authentication policy.
- URL parser accepts valid HTTPS/HTTP and IILP forms and rejects malformed schemes, credentials-in-URL, control characters and unsupported schemes.
- No gateway master secret appears in client bundles, browser storage, source control or network requests from the browser to third-party sites.
- External navigation is explicit and does not falsely report that a framed page loaded.
- Unit tests cover URL parsing, invalid input, IILP canonicalization and navigation state.
- CI lint/build/tests pass before the feature is marked ready.
