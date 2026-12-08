# IILP Protocol Specification — Version 1 Baseline

**Status:** Contract baseline for implementation and conformance review  
**Protocol identifier:** `IILP` application protocol; proposed logical URI scheme: `iilp://`  
**Initial version:** IILP/1

## 1. Protocol identity and transport

IILP 1.0 is an application-layer protocol. Its initial supported transport binding is HTTPS with TLS 1.2 or newer, using the `/api/iilp/v1` API namespace. The proposed `iilp://` URI is a logical service-addressing profile described separately; it is not a native transport, a registered IANA URI scheme, or evidence of browser/DNS/OS routing support. WSS is not declared a supported IILP 1.0 binding unless separately specified and tested.

An arbitrary HTTPS endpoint is not an IILP endpoint merely because it is reachable. Implementations must be configured with the IILP endpoint and supported version.

## 2. Design goals

- Stable, versioned message envelope.
- Transport independence with secure, explicitly defined bindings.
- Strict parsing and bounded resource use.
- Authenticated source identity and authorized destination.
- Correlation, idempotency and replay resistance.
- Synchronous request/response and asynchronous delivery.
- Extensible message types and content formats.
- Conformance tests shared by cloud and self-hosted implementations.

## 3. Target logical message model (not the current IILP 1.0 JSON wire schema)

The logical envelope contains:

| Field | Requirement | Meaning |
|---|---|---|
| protocol | Required | Literal protocol identifier `IILP` |
| version | Required | Major protocol version, initially `1` |
| message_id | Required | Globally unique message identifier |
| correlation_id | Conditional | Links request, response and related events |
| source | Required | Authenticated organization/application identity |
| destination | Required | Authorized destination organization/application |
| message_type | Required | Namespaced operation/event type |
| timestamp | Required | UTC creation time |
| content_type | Required | Payload media type |
| schema_id | Conditional | Registered schema identifier/version |
| idempotency_key | Required for mutating operations | Stable operation deduplication key |
| payload | Required | Application data, validated against schema |
| security_context | Optional metadata | Non-secret references to verified security context |

The sender's source fields are assertions, not proof of identity. The gateway derives the effective source principal from verified credentials and rejects mismatches.

The current repository evidence describes JSON messages over HTTPS; no separate binary codec/framing implementation was identified in the inspected repository tree. Do not assume binary framing, field tags or byte order. If a separate codec exists elsewhere, it must be located and independently mapped before claiming conformance.

## 3A. Current repository contract and compatibility boundary

The current gateway JSON schema at `contracts/iilp-envelope.schema.json` requires `messageId`, `destination`, `messageType`, `timestamp` and `payload`; `source` is optional and informational. The inspected gateway implementation on `feat/iilp-global-resolver-v1` additionally accepts exactly one of `destination` or `logicalAddress`. This implementation/schema mismatch must be resolved before asserting strict schema conformance.

The table above defines a future target logical model, not the current IILP 1.0 wire contract. Before implementation:
- Preserve the existing JSON API behavior and existing codec golden vectors.
- Map current camelCase fields to canonical protocol concepts in a documented binding/adapter.
- Introduce correlation identifiers, schema identifiers, explicit content types and idempotency metadata only through reviewed, versioned schema evolution.
- Treat authenticated partner identity as authoritative; never promote the optional `source` field into a trusted identity claim.
- Do not claim that the existing JSON API envelope by itself implements the full `iilp://` protocol framing.

Any mismatch between the existing codec, gateway JSON schema and this logical model must be recorded in a compatibility matrix before code changes. The compatibility matrix must identify each field, wire representation, required/optional status, validation behavior and migration strategy.

## 4. Message processing contract

1. Parse with strict frame boundaries and bounded lengths.
2. Verify protocol identifier and supported major version.
3. Authenticate the transport/client principal.
4. Validate signature, timestamp, nonce and replay window where the selected binding requires them.
5. Resolve organization/application identity from trusted credentials.
6. Enforce partner status, scopes, destination policy, quotas and rate limits.
7. Validate envelope and payload schema.
8. Apply idempotency for mutating operations.
9. Route to an approved handler/adapter.
10. Persist accepted asynchronous message and outbox event atomically.
11. Return an accurate lifecycle state and correlation identifier.
12. Emit redacted audit and telemetry events.

## 5. Lifecycle states

- `received`: request reached the gateway; not yet accepted for processing.
- `rejected`: failed validation, authentication, authorization or policy.
- `accepted`: validated and accepted for processing.
- `queued`: durable delivery work has been committed.
- `processing`: a worker currently holds a valid processing lease.
- `delivered`: destination transport acknowledged delivery.
- `processed`: destination/business handler confirmed successful processing.
- `retry_scheduled`: transient failure will be retried.
- `failed`: terminal failure or retry policy exhausted.
- `cancelled`: authorized cancellation completed before terminal processing.

HTTP 2xx acceptance is not proof of delivery or business completion. APIs must distinguish these states and expose a queryable delivery status.

## 6. Delivery semantics

The baseline is at-least-once delivery for asynchronous work. Exactly-once execution across independent networks is not promised.

- Use transactional outbox persistence.
- Use stable idempotency keys and enforce uniqueness within the correct tenant/operation scope.
- Use bounded exponential backoff with jitter and maximum attempts.
- Use worker leases, lease renewal and claim fencing to prevent stale workers from committing outcomes.
- Move exhausted jobs to a dead-letter/terminal-failure state.
- Preserve attempt history and operator actions.
- Manual retry must be authorized and audited.
- Consumers should deduplicate using message ID/idempotency key.

## 7. Security requirements

- TLS for all network transports.
- OAuth 2.0/OIDC or approved machine credential mechanisms.
- Signature verification where request signing is configured.
- Timestamp and nonce validation to reduce replay.
- Payload and frame size limits.
- Strict schema validation and content-type allowlists.
- Per-tenant authorization and destination allowlists.
- No secrets or bearer tokens in payloads, logs or audit text.
- Webhook signatures must cover an unambiguous canonical representation and include timestamp/replay controls.
- Secrets are stored in managed secret storage; only hashed/peppered credential verifiers are persisted where feasible.

## 8. Error model

Errors use stable machine-readable codes and include a request/correlation identifier. Do not disclose internal stack traces, secrets or cross-tenant resource existence.

Suggested categories: `malformed_message`, `unsupported_version`, `authentication_failed`, `authorization_denied`, `schema_invalid`, `destination_not_allowed`, `rate_limited`, `idempotency_conflict`, `message_not_found`, `delivery_failed`, `internal_error`.

HTTP status mapping is defined by each HTTP binding; transport status must not be confused with business processing status.

## 9. Versioning and compatibility

- Major protocol versions may introduce incompatible wire or semantic changes.
- Minor revisions may add optional fields only when old implementations safely ignore them.
- Unknown critical fields must cause a defined rejection; unknown non-critical extension fields may be ignored only where the codec specification permits.
- Publish schema versions and deprecation windows.
- Maintain golden codec vectors, malformed-frame tests and cross-version compatibility tests.
- Never silently reinterpret an existing field.

## 10. Transport bindings and API mapping

Initial secure bindings: HTTPS for request/response and WSS for persistent sessions. A binding specification must define framing, authentication, timeouts, reconnect behavior, maximum frame size and error mapping. The protocol identity remains IILP/1 over the configured secure transport.

REST-style management endpoints may administer partners and schemas, but are control-plane APIs and must not be confused with the IILP message protocol.

## 11. Conformance suite

A conforming implementation must pass:
- Valid message encode/decode round trips.
- Malformed, truncated, trailing-data and missing-field rejection.
- Unsupported-version rejection.
- Schema and content-type validation.
- Signature/timestamp/nonce tests where enabled.
- Cross-tenant and unauthorized-destination denial.
- Duplicate idempotency behavior.
- Outbox atomicity and crash recovery.
- Retry, lease expiry, claim fencing and dead-letter behavior.
- Status lifecycle and correlation tests.
- Cloud/self-hosted identical golden vectors.

## 12. Open wire-level decisions

The existing codec must be inspected before freezing exact byte-level details. Record and review: canonical field encoding, maximum frame size, integer widths, text normalization, extension-field rules, timestamp precision, canonical signing input and transport framing. Do not invent these values in an implementation without updating this specification and conformance vectors.
