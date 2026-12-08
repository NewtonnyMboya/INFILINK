# IILP M1 — Protocol Compatibility Matrix

**Status:** Initial repository evidence; implementation changes blocked pending contract decision  
**Assessment date:** 2026-12-08  
**Reference branch:** `feat/iilp-global-resolver-v1`  
**Reference commit:** `dbb9dbc48e3de04454648b962255324aff354562`  
**PAB-1 branch:** `docs/iilp-pab-1`

## 1. Scope and evidence

This matrix compares the IILP 1.0 specification, gateway JSON Schema, executable Pydantic request model and tests visible on the reference branch. It is not a production conformance certification.

Inspected artifacts:
- `docs/protocol/IILP-1.0.md`
- `docs/protocol/IILP-addressing-1.0.md`
- `contracts/iilp-envelope.schema.json`
- `services/iilp-gateway/app.py` (`MessageEnvelope`)
- `services/iilp-gateway/tests/test_gateway.py`

The inspected repository tree did not expose a separate binary codec/framing package or a binary golden-vector suite. The documented IILP 1.0 contract is JSON over HTTPS. If a codec implementation exists in another repository/package, it must be located before any byte-level conformance claim.

## 2. Current contract matrix

| Concern | IILP 1.0 document | JSON Schema | Gateway implementation | Finding / required action |
|---|---|---|---|---|
| Protocol layer | Application-layer protocol | Not represented in envelope | HTTPS API under `/api/iilp/v1` | Consistent with JSON-over-HTTPS; protocol negotiation/header needs explicit specification if required |
| Transport | HTTPS, TLS 1.2+; TLS 1.3 recommended | N/A | FastAPI HTTP endpoints; production TLS at ingress/adapter boundary | Document HTTPS as current supported binding; do not claim WSS conformance without separate spec/tests |
| `messageId` | Required, 8–128 characters | Required; matching pattern | Required; matching length/pattern | Aligned |
| `destination` | Required opaque registered key | Required string, 1–128 | Optional when `logicalAddress` supplied | **Mismatch** |
| `logicalAddress` | Separate proposed addressing profile; envelope destination remains opaque key | Not defined; additional properties forbidden | Optional; exactly one of destination/logicalAddress required | **Mismatch**; decide whether this is an extension/versioned envelope or routing metadata outside the v1 envelope |
| `source` | Optional, informational only | Optional string | Optional string | Aligned; never use as authenticated identity |
| `messageType` | Required, partner-authorized | Required string | Required string | Aligned at basic shape; verify exact policy validation parity |
| `timestamp` | RFC 3339 date-time string | Required date-time format | Required Pydantic datetime | Mostly aligned; test timezone-awareness and canonicalization explicitly |
| `payload` | Required JSON object | Required object | Required dictionary/object | Aligned at basic shape; payload byte limit and schema validation remain separate |
| Unknown fields | MUST reject | `additionalProperties: false` | Pydantic `extra="forbid"` | Aligned for model validation |
| Authentication | Bearer partner token + HMAC-SHA256 | Outside schema | Implemented in gateway request dependency/signature verifier | Verify every route uses the intended auth dependency |
| Signature input | timestamp + newline + nonce + newline + raw body | N/A | Same canonical byte construction in gateway | Aligned according to inspected implementation |
| Replay defense | Bounded timestamp and unique nonce | N/A | Timestamp skew and nonce uniqueness table | Verify PostgreSQL concurrency behavior and cleanup |
| Idempotency | Unique (partner identity, messageId) | Not represented | Gateway database/outbox logic | Verify transaction and duplicate response behavior under concurrent submissions |
| Delivery states | accepted, queued, processing, delivered, failed, rejected | N/A | Gateway status and worker implementation | Confirm exact persisted/public status mapping |
| Logical URI | Proposed `iilp://` addressing profile, not native routing | Not represented | Naming and registry code on reference branch | Keep this as a logical identifier; never fetch arbitrary client-provided URLs |

## 3. Critical discrepancy: destination versus logicalAddress

The IILP 1.0 document states that `destination` is a required opaque destination key and that logical addressing resolves through trusted registry policy.

The JSON Schema also requires `destination` and rejects unknown properties.

However, the inspected gateway Pydantic model accepts either:
- `destination`, or
- `logicalAddress`

and rejects requests containing both or neither. The tests explicitly exercise logicalAddress-only submission and ambiguous dual-field rejection.

This means the implementation can accept a request that the published JSON Schema rejects. It is a real contract mismatch, not a formatting difference.

### Decision required before changing code

Preferred compatibility-preserving approach:
1. Keep the existing IILP 1.0 envelope schema stable for clients that submit an opaque `destination`.
2. Treat logical service resolution as a separately versioned addressing/routing extension or a distinct route-planning operation.
3. If `logicalAddress` remains in message submission, publish an explicitly versioned schema/profile and define its negotiation and backward-compatibility behavior.
4. Add contract tests that validate the exact request body against the published schema and the gateway model.
5. Do not silently make `destination` optional in the IILP 1.0 schema.

A schema update alone is not sufficient: the normative protocol document, generated OpenAPI, gateway model, tests and SDKs must agree.

## 4. Protocol and naming decision

- IILP 1.0 is the application-layer protocol.
- HTTPS is the currently specified transport binding.
- `iilp://` is a proposed logical service URI scheme and registry name, not a transport protocol and not currently a registered IANA URI scheme.
- The logical URI must resolve only through trusted registry records and approved gateway routes.
- The URI must never be interpreted as a client-supplied URL or arbitrary network destination.
- WSS, binary framing and any independent codec require their own explicit specification and conformance evidence before being declared supported.

## 5. M1 implementation tasks

### M1.1 — Freeze existing v1 behavior
- Capture valid request examples and error responses from current tests.
- Validate JSON Schema and Pydantic behavior side by side.
- Preserve existing partner signing and idempotency semantics.

### M1.2 — Resolve envelope discrepancy
- Decide whether `logicalAddress` is outside v1 envelope, a negotiated extension, or a new major version.
- Update the normative protocol text and schema together.
- Add negative tests for schema/model divergence.
- Maintain a compatibility test for existing destination-only partners.

### M1.3 — Conformance suite
- Required/optional field tests.
- Unknown-field rejection.
- Invalid message ID, destination, message type, timestamp and payload tests.
- Destination/logical-address mutual-exclusion tests for the selected profile.
- HMAC valid/invalid signature tests.
- Timestamp-window and nonce-replay tests.
- Duplicate message ID and concurrent idempotency tests.
- Partner isolation and destination authorization tests.
- Durable outbox crash/restart and worker recovery tests.

### M1.4 — Release evidence
Record the exact commit SHA, test commands, SQLite results, PostgreSQL results, workflow URLs and any skipped tests. Passing feature-branch workflows do not establish conformance of `main` or the PAB-1 documentation pull request.

## 6. Exit criteria

M1 is complete only when:
- One authoritative IILP 1.0 envelope contract exists.
- The schema, normative spec, gateway model, OpenAPI and tests agree.
- Existing supported clients remain compatible or receive a documented migration path.
- Security, replay, authorization, idempotency and delivery conformance tests pass.
- SQLite and PostgreSQL integration suites pass on the same release candidate.
- Unsupported features (including WSS, binary framing or native URI handling) are explicitly marked as unsupported/proposed rather than implied by marketing or architecture diagrams.
