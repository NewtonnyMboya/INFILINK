# INFILINK Inter-network Link Protocol (IILP) 1.0

**Status:** Initial protocol specification for implementation review  
**Version:** 1.0.0  
**Scope:** Application-layer messaging between authenticated INFILINK partners and federated gateways.

## 1. Purpose and scope

IILP defines a versioned, authenticated message exchange contract for INFILINK services and independently operated partner gateways. It is an application-layer protocol. It does not replace IP, TCP, QUIC, TLS, DNS, Internet transit, or the physical telecommunications infrastructure. Initial deployments use HTTPS as the secure transport; a future transport binding requires a separately versioned specification and interoperability tests.

IILP 1.0 covers partner identity, message envelopes, addressing, request authentication, replay resistance, idempotency, delivery states, error handling, and compatibility. It does not define payment settlement, bank authorization, or a guarantee that a recipient completed the business action represented by a message.

The terms **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** are normative requirements.

## 2. Protocol identifiers and versioning

- Protocol name: `IILP`.
- Major version: `1`.
- Canonical API base path: `/api/iilp/v1`.
- JSON media type: `application/json` with UTF-8 encoding.
- Every message is validated against the versioned JSON Schema in `contracts/iilp-envelope.schema.json`.
- A major version changes when wire compatibility is broken. Backward-compatible optional capabilities may be introduced only under a documented minor revision and MUST NOT silently change existing field semantics.
- Implementations MUST reject unsupported major versions and MUST reject unknown envelope fields.

## 3. Message envelope

An IILP 1.0 message has these required fields:

| Field | Type | Meaning |
|---|---|---|
| `messageId` | string | Sender-generated idempotency identifier; 8–128 permitted characters |
| `destination` | string | Opaque registered destination key, not a URL or arbitrary network location |
| `messageType` | string | Partner-authorized message type |
| `timestamp` | RFC 3339 date-time string | Creation time in UTC or with an explicit offset |
| `payload` | JSON object | Application-defined message data |
| `source` | string, optional | Informational only; never authoritative for sender identity |

The authenticated partner identity is derived from credentials and signature verification. Receivers MUST NOT trust `source` to establish identity or authorization. The gateway MUST enforce configured payload-size limits and partner-specific destination/message-type policy before enqueueing a message.

## 4. HTTPS transport binding

IILP 1.0 deployments MUST use HTTPS with TLS 1.2 or newer; TLS 1.3 is RECOMMENDED. Public endpoints MUST use valid certificates and normal hostname verification. Cleartext HTTP MUST NOT be used for partner traffic.

The initial submission endpoint is `POST /api/iilp/v1/partner/messages`. Partner-scoped retrieval is `GET /api/iilp/v1/partner/messages`. Administrative endpoints are separate control-plane operations and MUST NOT be exposed to partner credentials.

The transport binding MUST enforce request timeouts, bounded body sizes, safe connection limits, and non-sensitive error responses.

## 5. Partner authentication and request signing

Partner requests use a bearer token for partner identification and an HMAC-SHA256 signature for request integrity. The submission request MUST include:

- `Authorization: Bearer <partner-token>`
- `X-IILP-Timestamp: <Unix-seconds>`
- `X-IILP-Nonce: <fresh-random-value>`
- `X-IILP-Signature: <lowercase-hex-HMAC-SHA256>`

The signed byte sequence is exactly:

```text
<timestamp>\n<nonce>\n<raw-request-body>
```

The HMAC key is the partner token. Implementations MUST compare signatures in constant time, enforce a bounded timestamp skew, reject reused nonces for the same partner within the acceptance window, and avoid logging credentials, signatures, or sensitive payload contents. Tokens MUST be stored as one-way keyed digests using a separately managed pepper, never in plaintext at rest. Credential rotation and revocation MUST take effect for subsequent requests.

## 6. Idempotency and message lifecycle

A `(partner identity, messageId)` pair MUST be unique. A repeated submission MUST NOT create a second logical message or a second outbox job. The gateway's accepted response means the gateway has durably accepted the message; it does not mean the destination has received or processed it.

The lifecycle states are:

- `accepted`: validated and durably recorded by the gateway.
- `queued`: awaiting a delivery worker claim.
- `processing`: leased by a delivery worker.
- `delivered`: a configured receiver returned a valid correlated acknowledgement.
- `failed`: retry budget exhausted or a permanent failure was recorded.
- `rejected`: rejected before durable acceptance by validation, authentication, authorization, quota, or policy checks.

A provider acknowledgement of `accepted` is evidence of provider acceptance only. It MUST NOT be represented as final business completion, settlement, or fulfillment.

Workers MUST use bounded retries, recover expired leases, and fence stale claims so an expired worker cannot overwrite the result of a newer claim. Downstream requests SHOULD carry a stable idempotency key derived from partner identity and `messageId`.

## 7. Addressing and destination resolution

IILP addresses identify registered logical services, not physical IP addresses. The proposed URI form and registry rules are specified in `docs/protocol/IILP-addressing-1.0.md`.

The envelope `destination` remains an opaque registry key. A client MUST NOT supply a URL, hostname, IP address, or port as a destination. The gateway resolves the key only through trusted operator-managed partner policy and deployment configuration. This separation is REQUIRED to prevent arbitrary outbound requests and server-side request forgery.

## 8. Federation and trust boundaries

Federation connects separately operated IILP gateways through explicit bilateral or administratively approved trust relationships. A gateway MUST authenticate the adjacent gateway, validate the message contract, apply local authorization and quota policy, and preserve the original authenticated sender identity as verifiable metadata. Trust MUST NOT be inferred solely from a network location or an address string.

IILP 1.0's current partner HMAC model is suitable for the existing gateway-to-partner boundary. Gateway federation requires a distinct gateway identity and key lifecycle; partner tokens MUST NOT be reused as federation credentials. Mutual TLS and signed gateway assertions are candidates for the federation profile and must be specified and tested before production federation is enabled.

## 9. Error handling

Implementations SHOULD use standard HTTP status classes and return a stable machine-readable error object with a non-sensitive code and correlation identifier. They MUST NOT disclose token validity details, signing keys, database errors, stack traces, internal hostnames, or provider credentials.

Clients SHOULD retry only transient failures and MUST reuse the same `messageId` when retrying the same logical message. Clients MUST NOT generate a new message ID merely because a response timed out.

## 10. Security and privacy requirements

- Enforce least privilege and partner-isolated reads.
- Enforce per-partner quotas atomically across gateway replicas.
- Validate destination and message-type policy before outbox insertion.
- Keep administrator keys, token peppers, partner tokens, database credentials, and provider credentials out of browser bundles and source control.
- Record security-relevant audit metadata without recording secrets or unnecessary payload data.
- Synchronize host clocks and monitor clock drift.
- Apply retention and deletion policies to message payloads, nonces, audit records, and delivery metadata.
- Complete independent security review and provider sandbox validation before financial or other regulated integrations are enabled.

## 11. Conformance requirements

An implementation claiming IILP 1.0 conformance MUST demonstrate:

1. JSON Schema validation and rejection of unknown fields.
2. Authenticated partner identity independent of the envelope `source` value.
3. Correct HMAC verification, timestamp-window enforcement, and nonce replay rejection.
4. Idempotent submission and partner-isolated retrieval.
5. Destination/message-type authorization and quota enforcement.
6. Durable outbox behavior, retry handling, lease recovery, and stale-claim fencing.
7. TLS hostname verification and safe outbound destination resolution.
8. Audit redaction and secret-handling controls.

Passing local automated tests is not evidence of provider connectivity, production certification, or end-to-end business completion. PostgreSQL integration, restore drills, operational monitoring, and independent security review remain release gates.

## 12. Implementation mapping

The current reference implementation is in `services/iilp-gateway/`. Existing API paths, envelope schema, HMAC verification, partner registry, destination policies, durable outbox, delivery worker, alert dispatcher, and SQLite/PostgreSQL support are the implementation baseline. Any divergence between this document and executable behavior MUST be resolved through tests and a documented spec revision; documentation alone does not establish implementation conformance.
