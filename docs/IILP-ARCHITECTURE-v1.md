# IILP Production Architecture Baseline (PAB-1)

**Status:** Architecture baseline for review  
**Product:** INFILINK Interoperability Layer Protocol (IILP)  
**Owner:** Infinity Cyber Technologies  
**Canonical repository:** https://github.com/NewtonnyMboya/INFILINK

## 1. Strategic mandate

IILP is universal, industry-neutral interoperability infrastructure. It enables independently operated applications, organizations and services to exchange structured messages and coordinate operations through a versioned protocol, authenticated identities, policy-controlled routing and reliable delivery.

Financial institutions and fintechs are the initial priority market, not the limit of the product. Supported domains include commerce, healthcare, education, government, telecommunications, logistics, SaaS and general enterprise systems.

IILP is independently deployable and supports cloud SaaS, customer-managed/self-hosted and hybrid deployment.

## 2. Non-negotiable architecture decisions

1. **Protocol identity and transport:** IILP 1.0 is the application-layer protocol exposed initially through HTTPS at `/api/iilp/v1`. The proposed `iilp://` logical service URI is a naming/addressing profile, not a native transport or currently registered IANA URI scheme. Do not claim native browser, DNS or operating-system routing. WSS requires a separately specified transport binding and conformance tests before it is treated as a supported IILP 1.0 transport.
2. **Plane separation:** Separate the data plane (message ingress, validation, routing and delivery) from the control plane (organizations, partners, credentials, policies, plans and administration).
3. **Independent deployment:** The protocol plane must run without a dependency on the INFILINK web dashboard or continuous connectivity to INFILINK Cloud.
4. **Identity separation:** Human users, organizations, applications and machine partners are distinct principals.
5. **Tenant isolation:** Every tenant-owned operation is authorized from trusted server-side identity and tenant context.
6. **Durability:** Accepted asynchronous messages and their outbox records are committed transactionally before acknowledgement.
7. **Observable operation:** Gateway, worker and security events feed INFILINK SENTINEL through a least-privilege interface.
8. **No false provider claims:** Bank, mobile-money and other provider integrations remain inactive until official onboarding, documentation, credentials and sandbox verification are complete.

## 3. Logical architecture

```text
External applications / institutions / services
                  |
        Partner APIs, SDKs, webhooks
                  |
             IILP Gateway
                  |
       +----------+-----------+
       |          |           |
   Protocol    Identity     Policy
    engine      checks      engine
       |          |           |
       +----------+-----------+
                  |
          Integration router
                  |
       Transactional outbox
                  |
          Delivery workers
                  |
       Approved provider adapters
                  |
       External destination systems

       Separate Control Plane
       - Organization and membership management
       - Partner and application registry
       - Credential lifecycle and scopes
       - Schema and policy administration
       - Usage, subscription and billing
       - Operator and audit interfaces

       Cross-cutting operations
       - PostgreSQL persistence
       - Logs, metrics and traces
       - INFILINK SENTINEL
       - Backup, restore and incident response
```

These are logical boundaries. Start with a modular service architecture and split services only when independent scaling, security boundaries or operational ownership justify it.

## 4. Plane responsibilities

### Data plane

- Accept IILP traffic over approved secure transports.
- Authenticate the calling application/partner.
- Validate protocol version, envelope, schema, size and destination.
- Enforce scopes, destination allowlists, quotas and rate limits.
- Apply replay protection and idempotency.
- Route synchronous requests or persist asynchronous work.
- Return lifecycle status and emit redacted audit/telemetry events.

### Control plane

- Manage organizations, members, applications and partner relationships.
- Issue, rotate, suspend and revoke partner credentials.
- Manage schemas, policies, connector configuration and entitlements.
- Expose authorized operator and partner dashboards.
- Meter usage and manage subscription state.
- Never expose master credentials or raw partner secrets to browser code.

### Sentinel and observability

SENTINEL is a separate monitoring and security-verification subsystem. It receives narrowly scoped health, metric, audit and security events. It does not become the gateway authorization authority, a privileged backdoor or an unrestricted database administrator.

## 5. Multi-tenant data boundaries

Every tenant-owned entity carries an immutable organization identifier. The server derives tenant membership from authenticated identity; a browser-supplied organization ID is only a requested resource selector, never proof of authorization.

Apply authorization at the API/service boundary and database constraints or PostgreSQL Row-Level Security where appropriate. Use separate database roles and least privilege. A shared PostgreSQL server may be used initially, with separate databases or tightly separated schemas for control plane, gateway and SENTINEL. Enterprise deployments may use dedicated databases or infrastructure.

## 6. Deployment profiles

### Cloud SaaS
- Operator-managed runtime, updates, backups and monitoring.
- Strong tenant isolation and subscription/usage enforcement.
- Separate production, staging and development environments.

### Self-hosted
- Customer-controlled network, runtime, database and secrets.
- Same release artifacts and protocol conformance suite as SaaS.
- Local operation must not require a permanent cloud control-plane connection.
- Optional, explicitly enabled remote support/telemetry.

### Hybrid
- Customer-managed data plane with optional hosted management services.
- Explicitly configured, authenticated and auditable cross-boundary links.
- Customer controls data residency and telemetry disclosure.

## 7. Deployment packaging

Initial packaging: OCI container images and Docker Compose for development/small installations. Provide Kubernetes-compatible manifests/Helm packaging for larger installations when operationally justified. Supply versioned migrations, health/readiness probes, environment configuration, secret-manager integration, backup/restore instructions and rollback procedures.

Android/PRoot is a development and test environment, not a dependable always-on production hosting target.

## 8. Trust boundaries

- Browser to web control plane.
- Partner client to IILP gateway.
- Gateway to database and message broker.
- Delivery worker to external provider.
- Identity provider to relying services.
- Customer self-hosted environment to optional hosted management/telemetry.
- SENTINEL to monitored services.

Every crossing requires explicit authentication, authorization, data minimization and auditability.

## 9. Architectural non-goals

- IILP is not itself a bank, payment scheme or regulated financial institution.
- IILP does not guarantee semantic compatibility between arbitrary systems; adapters and schemas must define mappings.
- IILP does not assume exactly-once delivery across external networks.
- SENTINEL does not replace endpoint security, identity enforcement or customer incident response.
- A configured integration is not a live/approved provider integration until independently verified.

## 10. Acceptance gates

Architecture review must verify: protocol identity preserved; data/control planes separated; independent self-hosted operation demonstrated; tenant isolation tested; secrets kept server-side; durable outbox behavior tested; SENTINEL access restricted; backup restoration and rollback demonstrated; cloud and self-hosted builds pass the same protocol conformance tests.

## 11. Repository alignment

Existing implementation remains authoritative where already present:
- `services/iilp-gateway/`: gateway and delivery worker.
- `services/sentinel/`: monitoring/security verification.
- `contracts/`: versioned protocol contracts.
- `apps/web/`: web control-plane experience.
- `docs/`: specifications and operations.

This baseline describes target architecture; it does not assert that every target component is implemented or production-ready.
