# IILP Federated Service Execution and Delivery 1.0

## Scope

Phase 6 connects the governed logical-service route to the transactional outbox worker. It records the selected logical address and route kind when a partner message is accepted, then dispatches the leased outbox job through either the configured local adapter or the authenticated federation transport.

## Submission and authorization

A partner may submit either a physical `destination` or a registered `logicalAddress`. A logical address is accepted only when its service and route are active, its federated peer (if any) is active, and the partner has an enabled destination policy allowing the route's destination key and message type. The route decision and outbox insertion occur in the same database transaction. The resolved route kind and destination are persisted with the message so later registry edits cannot silently rewrite an already accepted job.

## Delivery execution

The worker claims jobs with a lease and fencing token. The route-aware dispatcher selects:
- `local`: `IILP_DELIVERY_ADAPTER=module:function`, an operator-approved local HTTPS adapter.
- `federated`: the built-in `federation_adapter.send_delivery`, which uses the configured peer endpoint, peer credential, mTLS CA/client certificate/key and signed request protocol.

A successful adapter response is treated as the transport acknowledgement. Failures are retried with bounded exponential backoff; jobs reaching `IILP_DELIVERY_MAX_ATTEMPTS` become terminal `failed` jobs. An administrator can explicitly requeue a terminal job. Lease tokens fence stale workers from overwriting a newer claim. Delivery status is scoped to the authenticated originating partner through `GET /api/iilp/v1/partner/messages/{message_id}/status`.

## Receiving boundary and limitations

The remote gateway authenticates the peer and durably stores the envelope in its federation inbox with a unique source-gateway/message identifier. An accepted inbox acknowledgement confirms durable receipt, not completion of the destination business operation. A production end-to-end business result still requires a configured receiving-side service adapter and a two-gateway acceptance test with real mTLS identities and downstream acknowledgement semantics.

## Operations

Keep all federation tokens and private key material in the deployment secret manager. Do not place credentials in source control, message payloads, logs or shell history. Monitor worker heartbeats, pending/processing/failed job counts, retry age, peer status and certificate expiry. Exercise operator retry only after correcting the downstream cause.
