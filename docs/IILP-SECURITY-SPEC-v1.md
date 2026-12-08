# IILP Security Specification — Version 1 Baseline

**Status:** Security baseline; requires implementation review and threat-model validation.

## 1. Security objectives

Protect confidentiality, integrity, availability, tenant separation and accountability across users, organizations, applications, partners, gateways, workers, adapters and operators.

Security enforcement belongs in backend services and infrastructure, not browser presentation logic.

## 2. Principal types

- Human user: an authenticated person.
- Organization: tenant and administrative boundary.
- Application: registered software client owned by an organization.
- Partner: external organization/application relationship.
- Service identity: non-human workload identity.
- Platform operator: privileged platform administrator.
- Auditor: read-only, explicitly scoped access.

A login does not imply organization membership. A partner credential does not imply access to every application or destination.

## 3. Identity integration

Keycloak remains the initial INFILINK identity provider, using the existing `infilink` realm and preserving existing client configuration. IILP must remain identity-provider-neutral through an adapter/issuer configuration boundary.

- Interactive users: OIDC Authorization Code with PKCE.
- Machine-to-machine: OAuth 2.0 Client Credentials or an approved workload identity mechanism.
- Validate JWT signature against trusted keys, issuer, audience, expiry, not-before and required scopes.
- Cache signing keys safely and handle key rotation.
- Do not accept unsigned tokens or tokens from untrusted issuers.
- Resolve organization membership and roles server-side.
- Keep client secrets and gateway administrative credentials server-side only.

## 4. Authorization model

Use RBAC for administrative roles combined with resource/scoped policy checks for partner operations.

Suggested roles: `platform_owner`, `platform_admin`, `organization_owner`, `organization_admin`, `integration_operator`, `auditor`, `read_only`.

Every operation checks:
1. Principal is active and authenticated.
2. Principal belongs to the requested organization or has an explicit platform-level permission.
3. Principal has the required action scope.
4. Target resource belongs to the authorized tenant.
5. Partner/application status and policy permit the operation.
6. Destination and message type are allowed.

Never trust a tenant ID, role, source organization or partner ID supplied only in the request body.

## 5. Credential lifecycle

- Generate high-entropy credentials using a cryptographically secure random generator.
- Display newly issued secrets once only.
- Persist only a secure verifier (hash plus server-side pepper where appropriate); never store plaintext partner secrets.
- Support rotation with controlled overlap and explicit expiry.
- Support immediate suspension and revocation.
- Record issuer, owner, scope, creation, expiry, last-used metadata and revocation reason without recording secret material.
- Ensure revoked credentials are rejected across gateway replicas within the documented revocation propagation objective.
- Use secret manager/KMS facilities for signing keys, peppers and provider credentials.

## 6. Request integrity and replay protection

For signed requests, define a canonical signing input that includes method/operation, canonical path, timestamp, nonce, content digest and key identifier. Use a reviewed standard signature/HMAC construction; do not design a custom cryptographic primitive.

Validate:
- Signature in constant-time comparison where applicable.
- Timestamp against a bounded clock-skew window.
- Nonce uniqueness for the replay window.
- Body digest and canonicalization.
- Credential status and signing-key version.

TLS remains mandatory; message signatures do not replace transport encryption or authorization.

## 7. Tenant isolation and data protection

- Derive tenant context from verified identity and server-side membership.
- Include tenant ownership in database keys and constraints.
- Apply PostgreSQL RLS where suitable and test with the actual application roles.
- Do not let the web app connect directly to gateway tables.
- Restrict database roles to minimum required operations.
- Encrypt backups and sensitive storage.
- Define retention, export and deletion policies.
- Avoid logging payloads by default; redact personal, financial and authentication data.
- Keep control-plane, gateway and SENTINEL permissions distinct.

## 8. Network and application security

- TLS 1.2+ (prefer TLS 1.3 where supported) for external links.
- Explicit ingress and egress allowlists.
- Rate limits per credential, tenant, IP and operation as appropriate.
- Request/frame size limits, timeouts and bounded concurrency.
- SSRF defenses for webhook destinations and adapters: HTTPS allowlists, DNS/IP validation, block private/link-local/metadata ranges unless explicitly required for an approved private integration, and revalidate redirects/resolutions.
- Protect browser sessions with secure HTTP-only cookies, CSRF controls and strict origin/redirect allowlists.
- Apply dependency scanning, secret scanning, static analysis and container image scanning.

## 9. Audit and incident response

Record security-relevant events: authentication failures, authorization denials, credential issuance/rotation/revocation, policy changes, partner lifecycle, privileged actions, delivery overrides, export/deletion actions and configuration changes.

Audit events should be append-only to application roles, integrity-protected and retained according to policy. Do not include raw credentials or unnecessary payload content.

Define severity, incident ownership, escalation, containment, evidence preservation, recovery and post-incident review. SENTINEL receives scoped events and cannot silently override gateway policy.

## 10. Threat-model checklist

Review at minimum:
- Stolen or leaked partner credential.
- Cross-tenant identifier manipulation.
- Replay and duplicate financial/business operation.
- Malicious or oversized payload.
- SSRF through webhook or connector URL.
- Compromised worker or stale lease holder.
- Privileged operator misuse.
- Database compromise and backup exposure.
- Signing-key compromise and rotation.
- Queue flooding and resource exhaustion.
- Malicious schema/adapter update.
- Telemetry/logging disclosure.
- Self-hosted supply-chain or configuration compromise.

## 11. Release security gates

No production approval until authentication/authorization tests, cross-tenant denial tests, credential revocation tests, replay/idempotency tests, SSRF tests, secret scanning, dependency/container scans, backup encryption and restoration, audit integrity review and incident runbooks are evidenced.
