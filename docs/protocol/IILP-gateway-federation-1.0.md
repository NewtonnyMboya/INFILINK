# IILP Gateway Federation 1.0

Status: implementation baseline; transport deployment and peer identity verification remain operator responsibilities.

## 1. Scope

Gateway federation establishes a governed trust relationship between independently operated IILP gateways. This release provides peer registration, one-time credential issuance, operator activation/revocation, a signed identity handshake, replay protection and audit events. It does not yet provide message relay, route exchange, automated certificate enrollment, distributed key rotation or cross-gateway delivery guarantees.

## 2. Gateway identity

Each deployment MUST set a stable, unique `IILP_GATEWAY_ID`. The value is returned by the handshake endpoint as the local gateway identity. Operators MUST verify a peer's organizational identity and certificate fingerprint out of band before activation. Gateway IDs are not proof of ownership by themselves.

## 3. Peer lifecycle

1. An administrator registers a peer using `POST /api/iilp/v1/federation/peers` with `gateway_id` and `display_name`.
2. The gateway generates a high-entropy bearer credential, returns it once, and stores only a keyed digest using `IILP_TOKEN_PEPPER`.
3. New peers enter `pending` and cannot authenticate.
4. After out-of-band identity and mTLS certificate verification, an operator activates the peer using `POST /api/iilp/v1/federation/peers/{gateway_id}/activate`.
5. An operator revokes trust using `POST /api/iilp/v1/federation/peers/{gateway_id}/revoke`. Revocation is immediate for subsequent application handshakes and cannot be undone; re-enrollment requires a new gateway ID/credential record.

`GET /api/iilp/v1/federation/peers` exposes metadata only. Credentials are never listed or logged by the API.

## 4. Signed handshake

The peer calls `POST /api/iilp/v1/federation/handshake` with a JSON body:

```json
{"gateway_id":"gateway-east-01","protocol_version":"1.0"}
```

Required headers:

- `Authorization: Bearer <one-time-issued-peer-credential>`
- `X-IILP-Timestamp`: Unix seconds, within the configured clock-skew window.
- `X-IILP-Nonce`: fresh random URL-safe value, 16–128 characters.
- `X-IILP-Signature`: lowercase or uppercase hexadecimal HMAC-SHA256.

The signature input is the exact byte sequence:

```text
<timestamp>\n<nonce>\n<raw-request-body>
```

The HMAC key is the peer credential. The gateway compares signatures in constant time and inserts each nonce into `federation_nonces` under the authenticated gateway ID. Reuse returns HTTP 409. Old nonce records are pruned after twice the accepted clock-skew interval. The request body must identify the same gateway as the credential and request protocol version `1.0`.

A successful response identifies the local gateway and authenticated peer and returns the supported handshake capability identifiers. It does not grant access to partner message data or activate a route.

## 5. Transport security requirements

Federation endpoints MUST be exposed only over HTTPS with mutual TLS (mTLS). The ingress proxy MUST:

- require a client certificate chaining to the operator-controlled federation CA;
- validate certificate validity, client-auth usage, subject/SAN identity and revocation status;
- bind the verified certificate identity to the registered gateway ID through an operator-maintained mapping;
- reject missing or invalid client certificates;
- strip inbound identity headers and set any trusted upstream identity headers itself;
- prevent direct network access to the application listener that bypasses mTLS;
- monitor certificate expiry and rotate certificates before expiry.

Application HMAC authentication is defense in depth and provides request integrity/replay protection. It is not a replacement for mTLS. This repository change does not provision certificates, configure an ingress proxy or enable mTLS automatically. Do not activate peers until the deployment transport controls have been verified.

## 6. Audit and operational controls

Peer registration, activation, revocation and handshake outcomes are recorded in the gateway audit log. Administrators should alert on repeated signature failures, replay attempts, unexpected peer IDs and handshake failures. Peer credentials and `IILP_TOKEN_PEPPER` MUST remain in a secret manager and MUST NOT be committed to source control or included in logs.

## 7. Conformance boundary

The automated test suite covers pending/active/revoked behavior, signature validation, nonce replay rejection, duplicate peer registration, audit records and SQLite migration behavior. PostgreSQL migration integration tests run only when a disposable PostgreSQL test database is configured. A live mTLS deployment test, certificate-revocation test and cross-gateway network handshake remain deployment acceptance gates.
