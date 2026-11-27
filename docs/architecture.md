# INFILINK reference architecture

## Commercial control plane
Owns business accounts, onboarding, subscription plans, configurable pricing, entitlements, billing state and usage metering. Starter is initially KES 5,000/month. Professional and Enterprise prices are administrator-configurable; Enterprise may use custom contract terms.

## IILP protocol plane
Contains the independently deployable Gateway API, partner registry, credential lifecycle, message validation, durable storage, delivery, audit events, quotas, rate limits and approved provider adapters.

## Infrastructure plane
Target components: INFILINK-controlled Linux host or VM, container runtime, PostgreSQL, encrypted backups, TLS termination, monitoring and private deployment pipeline. Android/PRoot is suitable for development and testing, not dependable always-on production hosting.

## External systems
Banks, mobile-money providers and enterprise platforms connect through separately configured adapters. Live integration requires official onboarding, current API documentation, credentials, sandbox testing and provider approval. This scaffold does not imply a live Stanbic or M-Pesa connection.

## Trust boundaries
The browser must never receive gateway master keys or partner secrets. The control plane authenticates business users; the gateway independently authenticates each partner. Partner data access is scoped to the authenticated partner. Payment status is accepted only from verified server-to-server callbacks or reconciliation.

## Delivery sequence
1. Define and test the IILP envelope contract.
2. Implement partner registry, credential hashing, rotation and revocation.
3. Implement authenticated message submission and partner-isolated retrieval.
4. Add persistence, idempotency, replay protection, quotas and audit logs.
5. Add business accounts, configurable plans and verified billing.
6. Add provider adapters after official specifications and credentials are available.
7. Complete security review, backup/restore tests and monitoring before production.
