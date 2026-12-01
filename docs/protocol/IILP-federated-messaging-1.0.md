# IILP Federated Messaging 1.0

Status: implementation baseline; production cross-gateway acceptance requires verified mTLS deployment.

## 1. Scope and delivery boundary

This specification defines authenticated gateway-to-gateway message transfer and a durable receiving inbox. A source gateway sends a message to a registered remote gateway using the normal transactional outbox worker. The receiver authenticates the gateway, validates the message and persists it before acknowledging acceptance. This is a durable inbox receipt, not proof that a downstream application, bank, payment rail or end beneficiary processed or settled the message.

## 2. Sender configuration

The worker uses `federation_adapter:send_delivery`. The destination key on the source partner's authorized destination policy is the remote gateway ID. Deployment configuration maps gateway IDs to HTTPS origins and to the corresponding outbound peer credentials. The source gateway must have a stable `IILP_GATEWAY_ID`. A CA trust bundle and client certificate/private key are required for mTLS. Secrets and private keys are deployment-managed and must never be stored in source control or logged.

The adapter accepts only HTTPS origins on port 443, rejects URL user-info, paths, query strings and fragments, resolves public IP addresses and pins the TCP connection to a validated address while preserving hostname-based TLS verification. It presents the configured client certificate and validates the server certificate against the configured CA.

## 3. Request envelope

`POST /api/iilp/v1/federation/messages` carries exactly these fields:

```json
{
  "source_gateway_id": "gateway-west-01",
  "partner_id": "partner-west",
  "messageId": "message-00000001",
  "messageType": "invoice.created",
  "timestamp": "2026-12-01T10:00:00+00:00",
  "payload": {"invoice": "INV-1"}
}
```

The `source_gateway_id` must equal the identity associated with the active peer credential. The timestamp must be timezone-aware and within the configured clock-skew window. The request body is bounded by `IILP_MAX_MESSAGE_BYTES`.

Required headers are `Authorization: Bearer <remote-issued-peer-credential>`, `X-IILP-Timestamp`, `X-IILP-Nonce` and `X-IILP-Signature`. The signature is HMAC-SHA256 over the exact raw request bytes using `timestamp + newline + nonce + newline + raw_body`. The nonce is single-use per authenticated gateway. The TLS client certificate and application credential are independently verified.

## 4. Durable inbox and idempotency

The receiver stores the message in `federation_inbox` under a unique `(source_gateway_id, message_id)` constraint. The database commit happens before the HTTP acceptance response. A repeated message ID with identical partner, type, timestamp and payload returns HTTP 202 with `duplicate: true`. Reuse of the same ID with different content returns HTTP 409. A successful new receipt returns HTTP 202 with `status: accepted` and `duplicate: false`.

The sender's existing outbox worker marks its job delivered only after validating the acknowledgement message ID and status. If the receiver commits but the response is lost, the sender retries; the receiver's unique key makes this safe. The source worker's lease fencing prevents stale workers from changing a newer claim's state.

## 5. Operations and security

- Activate peers only after out-of-band identity and mTLS certificate verification.
- Authorize remote gateway IDs as destinations per partner; do not treat peer registration as blanket partner routing permission.
- Use separate credentials per gateway relationship and rotate by controlled re-enrollment.
- Restrict inbox inspection to administrators and protect the database at rest and in backups.
- Monitor peer revocations, signature failures, replay conflicts, inbox growth, delivery retries and exhausted outbox jobs.
- Do not expose the application listener directly where it bypasses mTLS ingress controls.

## 6. Conformance boundary

Automated tests cover authenticated peer receipt, source identity validation, nonce/signature enforcement, durable inbox insertion, identical-message deduplication, conflicting duplicate rejection, adapter request signing, mTLS configuration requirements and acknowledgement correlation. A live two-gateway mTLS network test and a downstream receiver/application integration test remain deployment acceptance gates.
