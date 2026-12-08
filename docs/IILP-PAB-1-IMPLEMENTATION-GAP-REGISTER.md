# IILP PAB-1 Implementation Gap Register

**Assessment date:** 2026-12-08  
**Baseline branch inspected:** `main` at `4ad513f10b438c5c8f9b39fbe7845489e4164f5f`  
**Purpose:** Record observable implementation evidence and separate it from target-state requirements. This is a repository review, not a production certification.

## 1. Confirmed existing foundations

Repository documentation and source inventory show:

- Independent FastAPI gateway under `services/iilp-gateway/`.
- Partner registration, one-time token issuance, revocation, HMAC-signed submissions, timestamp/nonce replay checks and partner-scoped message retrieval documented in the gateway README.
- Destination and message-type allowlists, rate limits and daily quotas.
- Durable delivery outbox and separately supervised `delivery_worker.py`.
- Worker lease renewal, claim-token fencing, expiry handling and recovery documented in the readiness guide and worker implementation.
- HTTPS adapter with destination hostname allowlisting, public-address checks, TLS hostname verification, redirect rejection, bounded timeout and idempotency key.
- Separate `alert_dispatcher.py`, operational metrics, worker heartbeat, alert lifecycle and notification outbox.
- PostgreSQL support with ordered schema migrations; the gateway README identifies migration version 6.
- Existing gateway, HTTPS adapter and PostgreSQL integration test files.
- Separate `services/sentinel/` monitoring subsystem and architecture documentation.

These are repository-level observations. They do not prove the current live runtime is healthy or that a real external provider has been connected.

## 2. CI evidence observed

- The repository's current `main` commit inspected for this review reports no commit status entries.
- The latest visible IILP PostgreSQL integration workflow run in the inspected Actions history succeeded on branch `feat/iilp-production-20261130`, commit `b7edffa936869585b7457eb15cc7751d6fd269e1`, on 2026-12-05.
- The latest visible IILP Gateway CI success in the inspected history was on `feat/infilink-browser-ecosystem-v1`, commit `b6f4db0eda42287bc6aa62b1aed4a3e07b434331`, on 2026-12-03.
- These successful feature-branch runs are useful evidence but are not a passing check on the current `main` commit or on the documentation-only PAB-1 pull request.

Before release, run both SQLite and PostgreSQL suites against the exact release candidate and retain the run URLs and commit SHA.

## 3. Gaps to resolve before declaring full IILP conformance

### G1 — Protocol identity and wire contract
The current IILP 1.0 normative document on `feat/iilp-global-resolver-v1` defines JSON over HTTPS at `/api/iilp/v1`; it describes IILP as an application-layer protocol. The proposed `iilp://` URI is a logical addressing profile, not a native transport or currently registered IANA URI scheme. The inspected repository tree did not expose a separate binary codec/framing implementation.

The JSON Schema requires `destination` and rejects unknown properties. The gateway `MessageEnvelope` model on `feat/iilp-global-resolver-v1` accepts exactly one of `destination` or `logicalAddress`; tests exercise logicalAddress-only submission. The published schema and executable model therefore diverge.

**Action:** Use `docs/IILP-M1-COMPATIBILITY-MATRIX.md` as the current evidence record. Decide how logicalAddress is versioned without silently breaking destination-only IILP 1.0 clients. Align normative spec, schema, Pydantic model, OpenAPI and tests. Do not claim WSS, binary framing or native `iilp://` routing until separately specified and tested.

### G2 — Organization-to-partner ownership
The current gateway public API documentation is partner-centric. The target platform model requires every partner and application to be owned by an organization, with membership and authorization enforced server-side.

**Action:** Inspect current gateway/control-plane database models and implement explicit organization ownership mapping if not already present. Add cross-organization access-denial tests before exposing partner administration in the dashboard.

### G3 — Identity boundary
The current gateway README documents administrator-key and partner-token authentication, with HMAC-signed partner requests. The platform architecture separately defines Keycloak/OIDC for human control-plane identity.

**Action:** Preserve the distinct human and machine identity boundary. Define how server-side control-plane authorization administers gateway partners using a least-privilege service identity. Decide whether OAuth client credentials, workload identity or existing partner credentials are used for each machine integration. Do not expose gateway administrator credentials to the browser.

### G4 — Correlation and status contract
The target logical protocol requires correlation and an explicit distinction between gateway acceptance, queueing, transport delivery and destination/business processing.

**Action:** Verify the current API response and persistence model. Add correlation identifiers and status transitions through backward-compatible schema/API evolution. Do not equate HTTP acceptance or provider acceptance with final business completion.

### G5 — Schema registry and version negotiation
A JSON schema exists, but a complete registry lifecycle, protocol negotiation contract and compatibility policy still require evidence.

**Action:** Define immutable schema identifiers/versions, compatibility rules, deprecation policy and conformance vectors. Reject unsupported major versions explicitly.

### G6 — Deployment parity
Cloud and self-hosted are strategic requirements. The repository architecture describes a Linux/container deployment target, but each profile must be demonstrated.

**Action:** Add reproducible installation, upgrade, backup/restore and rollback tests for both profiles. Self-hosted core gateway operation must not require continuous INFILINK Cloud connectivity.

## 4. Recommended next engineering gate: M1 — Protocol conformance

Sequence:
1. Locate and inspect codec implementation and tests.
2. Record current JSON API schema and actual wire framing.
3. Create a compatibility matrix; resolve naming and required-field differences.
4. Freeze the IILP/1 protocol identifier, framing and version negotiation contract.
5. Add golden vectors and malformed/truncated/trailing-data tests.
6. Add API-to-codec binding tests without breaking current gateway clients.
7. Run the conformance suite on the release candidate and record exact commit/test evidence.

## 5. Explicit non-claims

This register does not claim:
- Current `main` has passing CI checks.
- Cloud and self-hosted deployments have both passed acceptance.
- A production IILP resolver or complete `iilp://` wire binding is already deployed.
- Keycloak currently authenticates every partner directly at the gateway.
- Any bank, mobile-money or other external provider is live or approved.
- The platform is production-certified financial infrastructure.

Update this register as each gap is resolved, linking implementation commits, test runs and deployment evidence.
