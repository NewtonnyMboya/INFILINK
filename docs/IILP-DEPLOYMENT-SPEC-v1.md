# IILP Deployment Specification — Version 1 Baseline

**Status:** Deployment baseline for cloud SaaS, self-hosted and hybrid profiles.

## 1. Deployment invariants

All deployment profiles use the same IILP protocol contract, core application release, database migration set and conformance tests. Configuration may differ; protocol semantics must not.

The IILP data plane must continue operating in a self-hosted environment without a permanent dependency on INFILINK Cloud.

## 2. Cloud SaaS profile

Operator-managed shared or dedicated environment:
- TLS edge, WAF and ingress controls.
- Web/control-plane application.
- IILP gateway replicas.
- Separate supervised delivery worker process.
- PostgreSQL with restricted network access and encrypted backups.
- Durable message broker only where required by the selected architecture; the transactional outbox remains the source of truth for pending delivery.
- Keycloak or configured OIDC provider.
- SENTINEL, metrics, logs, traces and alerting.
- Secret manager and private deployment pipeline.

Tenant isolation, metering and entitlements are enforced server-side.

## 3. Self-hosted profile

Customer-managed Linux host, VM, private cloud or Kubernetes environment:
- Same signed/immutable application images as SaaS.
- Customer-controlled ingress, DNS, TLS and firewall.
- Customer-controlled PostgreSQL and backups.
- Customer-controlled identity provider configuration.
- Local secret storage and key rotation.
- Local SENTINEL or compatible telemetry endpoint.
- Documented offline upgrade and recovery process.

Remote telemetry and hosted management are opt-in, scoped and documented. No remote support tunnel or privileged callback is enabled by default.

## 4. Hybrid profile

A customer may operate the gateway/data plane in its own environment while using selected hosted control-plane capabilities. Each cross-boundary flow must specify:
- Direction and initiating party.
- Authentication and authorization method.
- Data categories and minimization.
- Network endpoint and egress policy.
- Failure and offline behavior.
- Audit ownership and retention.
- Revocation and disconnection procedure.

## 5. Container and orchestration packaging

Initial release:
- OCI images with pinned versions and provenance.
- Docker Compose for development and small deployments.
- Kubernetes/Helm packaging when operationally justified.
- Non-root containers, read-only filesystem where practical, dropped Linux capabilities and resource limits.
- Explicit health, readiness and liveness probes.
- Graceful SIGTERM handling and bounded shutdown.
- Restart policies and dependency readiness checks.

Android/PRoot may be used for development/testing but is not the production availability target.

## 6. Configuration and secrets

Provide documented environment variables/configuration schema. Validate required values at startup and fail closed on missing security-critical configuration.

Never commit secrets or place them in frontend-exposed variables. Use deployment secret managers or customer-managed secret stores. Rotate signing keys and credentials using documented overlap and revocation procedures.

## 7. Database and migration operations

- Versioned, forward-reviewed migrations.
- Back up before destructive or incompatible changes.
- Use least-privilege migration credentials distinct from runtime credentials.
- Apply migrations as a controlled release step.
- Verify migration success and application compatibility.
- Test backup restoration, not merely backup creation.
- Define retention, point-in-time recovery availability and RPO/RTO per deployment tier.

## 8. Observability and operations

Expose authenticated/restricted health and readiness checks. Collect structured logs, metrics and traces with secrets and sensitive payloads redacted.

Minimum signals: request rate, error rate, latency, active connections, queue depth/age, delivery attempts, dead-letter count, worker lease expiry, database pool saturation, auth failures, quota denials and service resource use.

Define alert thresholds from measured baselines and service objectives. SENTINEL must use least-privilege event/health interfaces.

## 9. Release, upgrade and rollback

- Build once and promote the same immutable artifact through environments.
- Pin dependencies and images.
- Run unit, integration, protocol-conformance and security checks.
- Verify migration compatibility.
- Deploy with health gates and bounded overlap/draining.
- Retain previous known-good artifact and configuration.
- Roll back application versions only when database schema compatibility permits; otherwise execute a reviewed forward-fix/restore plan.
- Record release version, commit, migration state and operator.

## 10. Production readiness checklist

- [ ] TLS and ingress policies verified.
- [ ] Secrets managed outside source control.
- [ ] Authentication and tenant authorization verified.
- [ ] PostgreSQL restricted and backups encrypted.
- [ ] Restore drill completed and recorded.
- [ ] Worker crash/restart/retry behavior tested.
- [ ] Queue/outbox monitoring and alerting operational.
- [ ] Health/readiness checks authenticated or appropriately restricted.
- [ ] SENTINEL event flow and alert ownership verified.
- [ ] Deployment rollback tested.
- [ ] Cloud and self-hosted conformance tests pass.
- [ ] Customer data retention and incident procedures documented.

## 11. Availability objectives

Do not advertise uptime, throughput, RPO or RTO until measured and contractually defined for a deployment tier. Establish service-level objectives from production-like load tests and operational evidence.
