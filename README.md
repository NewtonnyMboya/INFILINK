# INFILINK

Independent infrastructure for the INFILINK platform and the International InfiLink Protocol (IILP).

> **Canonical INFILINK ecosystem repository:** This repository is the system of record for all INFILINK applications, IILP services, SENTINEL security, integrations, infrastructure, documentation and releases. See [Ecosystem Repository Governance](docs/ecosystem-governance.md).

## Project goals

- Provide a secure IILP gateway for authenticated partner-to-partner messaging.
- Provide a commercial control plane for business onboarding, plans, entitlements and usage.
- Integrate external financial and enterprise systems through isolated adapters.
- Keep deployment, data ownership, secrets and operational controls under INFILINK's control.

## IILP protocol specification

- [IILP 1.0 protocol specification](docs/protocol/IILP-1.0.md)
- [IILP logical addressing 1.0](docs/protocol/IILP-addressing-1.0.md)
- [IILP Global Service Registry 1.0](docs/protocol/IILP-service-registry-1.0.md)

## Repository layout

- `services/iilp-gateway/` — IILP gateway service scaffold and implementation notes.
- `docs/` — architecture, security and operational design.
- `contracts/` — protocol message contracts.
- `infra/` — deployment and operations templates (to be added).

## Current status

This repository is the initial project scaffold. It does not yet provide a production-ready gateway, live bank connectivity, payment processing, or production hosting. Those capabilities must be implemented and tested before launch.

## Security rules

- Never commit API keys, passwords, private keys, access tokens, identity files or production connection strings.
- Use environment variables or a managed secret store for runtime secrets.
- Store partner credentials as hashes where possible; support rotation and revocation.
- Authenticate the partner independently of message fields. Never trust a client-supplied `source` as identity.
- Enforce message size limits, timestamp windows, idempotency, rate limits and partner-level data isolation.
- Do not treat a browser redirect or screenshot as proof of payment.

## Development

See [docs/architecture.md](docs/architecture.md), [docs/security.md](docs/security.md) and [services/iilp-gateway/README.md](services/iilp-gateway/README.md).

## License

No license has been selected yet. All rights are reserved unless a license is added by the repository owner.

# INFILINK SENTINEL

## Security and observability

- `services/sentinel/` — INFILINK SENTINEL security and monitoring service scaffold.
- `docs/sentinel-architecture.md` — Sentinel topology and integration phases.
- `docs/sentinel-security.md` — Sentinel security baseline.

Sentinel is an initial implementation scaffold, not yet deployed or connected to live production services. See `services/sentinel/README.md` for run instructions and limitations.

## INFILINK Web

- `apps/web/` — Next.js App Router and TypeScript application foundation for the INFILINK commercial control plane.
- Local setup and environment configuration: `apps/web/README.md`.
- The initial UI shell and health endpoint are scaffolding only. Keycloak OIDC, tenant authorization, live gateway metrics, billing and production deployment must be configured and tested before use.


IILP gateway federation peer governance and signed handshake are documented in [the federation specification](docs/protocol/IILP-gateway-federation-1.0.md) and [gateway operations guide](services/iilp-gateway/README.md#gateway-federation-phase-3).


Federated message routing and the durable gateway inbox are documented in the [IILP Federated Messaging 1.0 specification](docs/protocol/IILP-federated-messaging-1.0.md) and [gateway operations guide](services/iilp-gateway/README.md#federated-message-delivery).

Logical service route governance and partner-scoped routing authorization are implemented in [the IILP gateway operations guide](services/iilp-gateway/README.md#governed-service-routing-phase-5).
