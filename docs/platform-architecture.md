# INFILINK platform architecture

## Purpose and deployment boundary

INFILINK is an independently operated, multi-tenant business integration platform. Its application, identity configuration, protocol gateway, data, secrets, monitoring and deployment pipeline remain under INFILINK control. The web application is a control-plane interface; it is not the protocol gateway and must never become a holder of partner credentials.

This document integrates the existing IILP Gateway, INFILINK SENTINEL and the Next.js web foundation into one deployment and trust model. It describes the target architecture, not a claim that every component is already deployed or production-ready.

## Logical architecture

```mermaid
flowchart TB
  U[Business users and organization admins]
  P[Approved partner systems]
  E[External bank / enterprise providers]

  U --> EDGE[Cloudflare DNS, TLS, WAF, rate controls]
  P --> EDGE
  E --> EDGE

  EDGE --> WEB[INFILINK Web - Next.js]
  WEB --> IDP[Keycloak - OIDC]
  WEB --> BFF[Server-side BFF / control-plane API]

  BFF --> CP[Commercial control plane]
  BFF --> GW[IILP Gateway API]
  P --> GW
  GW --> DB[(PostgreSQL - gateway data)]
  CP --> CDB[(PostgreSQL - control-plane data)]
  GW --> OUT[Durable delivery outbox / worker]
  OUT --> ADAPTER[Allowlisted provider adapters]
  ADAPTER --> E

  GW --> AUDIT[Security and operational events]
  CP --> AUDIT
  IDP --> AUDIT
  AUDIT --> SENT[INFILINK SENTINEL]
  SENT --> OBS[Logs, metrics, alerts and incident workflow]
```

## Planes and ownership

### 1. Experience plane

- `apps/web/` is the Next.js App Router application for the commercial control plane.
- Browser code renders pages and submits user actions; privileged operations execute server-side.
- The web app calls the control-plane API and approved gateway endpoints through server-side code.
- No gateway administrator key, partner token, Keycloak client secret or database credential may be sent to the browser or placed in a `NEXT_PUBLIC_*` variable.

### 2. Identity and access plane

- Keycloak is the central OpenID Connect identity provider.
- Use Authorization Code flow with PKCE, exact redirect URI allowlists, secure HTTP-only cookies, CSRF protection, short-lived access tokens and controlled refresh-token rotation.
- Preserve the existing `infilink` realm and existing `infilink-web` client configuration while integrating.
- The existing `infilink-adnin-api` client is an explicitly protected legacy/configured client: do not rename, delete or repurpose it.
- Create/configure a dedicated `infilink-api` client only after checking the live realm for an existing client with that ID. Keep service credentials confidential and server-side.
- Map identity to organization membership and application roles on the server. A valid login alone does not authorize access to an organization or partner.
- Suggested roles: platform_owner, platform_admin, organization_owner, organization_admin, integration_operator, auditor and read_only. Enforce permissions in APIs, not only in UI navigation.

### 3. Commercial control plane

Owns organization onboarding, memberships, subscription lifecycle, plan entitlements, usage metering, billing state and administrative workflows.

- Tenant-scoped records must carry an immutable organization/tenant identifier.
- Resolve tenant membership from the authenticated server-side identity; never accept a browser-supplied tenant ID as proof of access.
- Starter plan initial price: KES 5,000/month. Professional and Enterprise prices remain administrator-configurable; Enterprise may use custom contract terms.
- Billing state and entitlements are server-authoritative. A browser redirect or screenshot is not proof of payment.
- Record subscription and entitlement changes in an auditable event trail.

### 4. IILP protocol plane

The existing `services/iilp-gateway/` remains an independently deployable FastAPI service.

- Authenticate every partner independently using its issued credential and request-signature controls.
- Derive partner identity from the authenticated credential, never from a message body field.
- Enforce partner status, scopes, message-type policy, destination allowlists, payload size, timestamp window, nonce/replay protection, idempotency, quotas and rate limits.
- Scope every partner retrieval to the authenticated partner.
- Store accepted messages and delivery-outbox records transactionally.
- Run `delivery_worker.py` as a separate supervised process with an explicitly configured adapter.
- The web control plane may administer partner metadata through a server-side service boundary; it must not expose the gateway master key or partner tokens to browsers.
- Display a newly issued partner token once only. Persist only a secure hash/pepper-protected representation and support rotation and immediate revocation.

### 5. Data plane

Use PostgreSQL as the durable production datastore. Keep ownership boundaries explicit:

- Control-plane data: organizations, memberships, plans, subscriptions, entitlements, usage and billing records.
- Gateway data: partners, credential hashes, messages, delivery jobs, idempotency/nonce records and gateway audit metadata.
- Sentinel data: security events, alert state and operational observations, with retention and access controls.

A shared PostgreSQL server may be used initially, but use separate databases or tightly separated schemas and least-privilege database roles. Do not let the web application connect directly to gateway tables. Apply tenant isolation in API authorization and database constraints/policies; test cross-tenant denial explicitly. Use encrypted backups and prove restore procedures before production.

### 6. Integration plane

Banks, mobile-money providers and enterprise systems connect through separately reviewed adapters. Each adapter must have:

- Official provider documentation, approved onboarding and sandbox credentials.
- Dedicated secret storage and credential rotation.
- HTTPS, destination allowlists, strict timeouts, outbound authentication and idempotency.
- Verified server-to-server callbacks or reconciliation for payment state.
- Contract tests, sandbox tests, operational metrics and a documented failure/retry policy.

No live Stanbic, M-Pesa or other financial connection is implied by this architecture or current scaffold.

### 7. Security and observability plane

INFILINK SENTINEL remains a separate service under `services/sentinel/`. Integrate it through narrowly scoped event and health interfaces rather than giving it unrestricted database or administrator access.

Collect authentication failures, privileged actions, partner credential lifecycle events, gateway delivery failures, quota/rate-limit events and service health. Redact secrets and sensitive payloads. Restrict alert access and define retention, escalation and incident-response procedures.

## Request and trust flows

### Business user

1. User reaches the web application through Cloudflare HTTPS.
2. Web redirects to Keycloak using OIDC Authorization Code + PKCE.
3. Keycloak authenticates the user and returns the authorization response to the exact registered callback.
4. Server validates the response and establishes a secure session.
5. Each control-plane request checks user status, organization membership, role and requested resource scope.
6. Server performs authorized operations and records audit metadata.

### Partner message

1. Partner sends an IILP request directly to the gateway endpoint over TLS.
2. Gateway validates the partner credential, signature, timestamp and nonce.
3. Gateway enforces partner status, scopes, quotas, payload schema and idempotency.
4. Message and outbox job are committed atomically.
5. A supervised worker invokes only the configured allowlisted adapter.
6. Delivery outcome and audit metadata are recorded; retries use bounded backoff and a maximum attempt count.

## Deployment topology

Target production on an INFILINK-controlled Linux host or VM using Docker/Compose initially. Android/PRoot remains suitable for development and testing, not dependable always-on production hosting.

Minimum production services:

- Cloudflare DNS, TLS, WAF and tunnel/edge routing.
- Next.js web application.
- Keycloak identity service.
- IILP Gateway API and separate delivery worker.
- PostgreSQL with restricted network access, encrypted backups and point-in-time recovery where supported.
- INFILINK SENTINEL and central logs/metrics/alerts.
- Private deployment pipeline and managed runtime secrets.

Keep development, staging and production isolated. Use immutable image builds, dependency scanning, reviewed migrations, health checks, rollback procedures and tested backup restoration.

## Repository integration map

| Repository path | Responsibility |
| --- | --- |
| `apps/web/` | Web experience and server-side BFF |
| `services/iilp-gateway/` | Partner authentication, IILP API, persistence and outbox |
| `services/sentinel/` | Security and operational monitoring |
| `contracts/` | Versioned protocol schemas |
| `docs/` | Architecture, security and operations |
| `infra/` | Target location for Compose, proxy, deployment and monitoring templates |

## Implementation sequence

1. Reconcile the live Keycloak realm and clients; preserve existing configuration and verify OIDC callback/logout behavior.
2. Implement the web server-side session and BFF, then enforce organization membership and role checks.
3. Add control-plane persistence and tenant-isolation tests for organizations, memberships, plans and entitlements.
4. Integrate the BFF with the gateway using server-side credentials and least-privilege administrative operations.
5. Add partner onboarding, credential rotation/revocation and organization-to-partner ownership mapping.
6. Connect SENTINEL to structured, redacted gateway, identity and control-plane events.
7. Add production Compose/deployment templates, secrets, migrations, backups, monitoring and restore tests.
8. Implement provider adapters only after provider approval and sandbox validation.
9. Complete security review, cross-tenant tests, load tests and operational acceptance before production launch.

## Production-readiness gates

The current repository contains a web foundation and gateway/SENTINEL scaffolding. The presence of a health endpoint or configured URL is not proof that a dependency is reachable. Before launch, verify live OIDC login, API authorization, tenant isolation, PostgreSQL integration, worker delivery, secret handling, alerting, backup restoration, deployment rollback and provider sandbox certification.
