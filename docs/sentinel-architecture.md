# INFILINK SENTINEL Architecture

## Role
Sentinel is a separate security-monitoring and verification plane. INFILINK Core and the IILP Gateway remain responsible for business logic, protocol routing and authorization. Sentinel supplies health visibility, message-signature verification and security audit events.

## Logical topology
```text
INFILINK CORE -----------+
IILP GATEWAY ------------+----> INFILINK SENTINEL
PARTNER ADAPTERS --------+       |-- Health / metrics
HOSTED SERVICES ---------+       |-- HMAC verifier
                                 |-- Audit event writer
                                 +-- Alerting (planned)
```

## Trust boundaries
- Register each monitored component explicitly; do not trust self-asserted partner identity fields.
- Use unique, high-entropy HMAC secrets per integration in production.
- Use HTTPS/TLS; HMAC is not encryption.
- HMAC verification is not authorization. The receiving business service must still enforce partner identity, scopes, permissions, replay protection and idempotency.
- The initial implementation is passive and does not scan networks or block hosts.
- Restrict health and metrics endpoints at the network edge if operational metadata is sensitive.

## Delivery phases
1. Core service, health endpoint, HMAC verification, basic counters and audit events.
2. IILP Gateway integration using a dedicated service identity and per-partner keys.
3. Host/service telemetry, alert delivery, retention and incident runbooks.
4. Operator dashboard, role-based access and audited response workflows.
5. Production hardening, backups, recovery tests and independent security review.
