# IILP Implementation Roadmap — PAB-1

**Status:** Engineering execution baseline  
**Governance:** Feature branch and reviewed pull request to `main`.

## 1. Delivery principles

- Preserve working gateway, codec, worker and identity implementations.
- Inspect existing code and tests before refactoring.
- Deliver small, reviewable changes with measurable acceptance evidence.
- Do not mark a milestone complete because documentation or a health endpoint exists.
- Keep cloud and self-hosted protocol behavior identical.
- Record blockers and skipped/unverified tests explicitly.

## 2. Milestones and exit criteria

### M0 — Architecture and contract baseline
Deliver: architecture, protocol, security, deployment and roadmap specifications.
Exit: architecture review completed; protocol identifier and existing codec compatibility preserved; open decisions assigned.

### M1 — Protocol conformance
Deliver: canonical wire/codec specification, golden vectors, schema validation and compatibility suite.
Exit: round-trip, malformed/truncated/trailing-data, missing-field, unsupported-version and cross-version tests pass.

### M2 — Gateway production hardening
Deliver: authenticated ingress, tenant/partner isolation, transactional persistence, idempotency, replay protection, quotas and rate limits.
Exit: security and integration tests pass; persistence survives process restart; no cross-tenant retrieval.

### M3 — Delivery reliability and operations
Deliver: outbox/worker lifecycle, lease renewal/fencing, bounded retry, dead-letter handling, graceful shutdown, health/readiness, metrics and operator inspection/retry.
Exit: crash recovery, duplicate delivery, stale worker and exhausted retry tests pass; operational alerts verified.

### M4 — Identity and partner management
Deliver: Keycloak/OIDC integration, machine identities, organization-to-partner ownership, credential hashing/rotation/revocation and partner administration.
Exit: unauthorized/revoked credentials denied; browser never receives privileged secrets; organization access tests pass.

### M5 — Integration and developer platform
Deliver: adapter interface, webhook signing, destination allowlists, schema registry, API documentation and initial SDK.
Exit: contract tests and sandbox integration tests pass for each enabled adapter.

### M6 — SENTINEL and audit
Deliver: scoped health/metrics/security events, alert lifecycle, audit integrity and incident runbooks.
Exit: gateway and worker failures generate actionable alerts; SENTINEL cannot bypass authorization.

### M7 — Dual deployment
Deliver: reproducible cloud and self-hosted packaging, migration automation, secrets, backup/restore, upgrades and rollback.
Exit: clean install, upgrade, restore and protocol conformance pass in both profiles.

### M8 — Commercial release
Deliver: tenant plans, entitlements, usage metering, billing integration, licensing, support and service objectives.
Exit: billing is server-authoritative; usage is reconciled; product and operational claims are evidenced.

## 3. Immediate engineering sequence

1. Inspect the current IILP codec, gateway API, delivery worker, migrations and tests.
2. Reconcile this baseline with existing implementation and record deviations.
3. Complete M1 protocol conformance without breaking existing IILP/1 vectors.
4. Continue delivery observability and operator controls, preserving existing lease/fencing/recovery behavior.
5. Verify PostgreSQL integration tests and remove skipped tests only with a documented, passing test path.
6. Complete partner identity, tenant isolation and revocation tests.
7. Integrate SENTINEL events.
8. Package and test cloud and self-hosted deployments.
9. Open reviewed pull requests for each implementation milestone.

## 4. Required evidence per milestone

Each milestone records:
- Scope and design decision.
- Changed files and database migrations.
- Test commands and actual results.
- Security/tenant-isolation evidence where relevant.
- Known limitations and skipped tests.
- Commit SHA and pull request.
- Deployment status, separately from code status.

## 5. Release gates

No production release until protocol conformance, tenant isolation, authentication/authorization, idempotency, durable delivery/recovery, secret management, audit/monitoring, backup restoration, rollback and both deployment profiles have passing evidence.

## 6. Current-state discipline

This roadmap is a target plan. Existing repository work must be inspected before assigning completion. In particular, a previous status report identified delivery-worker lease renewal, claim fencing, expiry enforcement, crash recovery and migration v3 as implemented; verify those against the current branch and tests rather than reimplementing them. PostgreSQL and SQLite test completion and CI status must be rechecked before release.
