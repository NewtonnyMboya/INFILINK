# IILP Service Routing 1.0

Status: governed route-binding and authorization-plan implementation baseline. It does not claim end-to-end business delivery.

## Route model

An active service registry record may have one route binding. The binding names a configured destination key and optionally an active federation gateway ID. A missing gateway ID denotes a local adapter route; a gateway ID denotes a federated route. Physical network endpoints remain deployment configuration and are never returned by registry or routing APIs.

Bindings are created or replaced in `pending` state. An operator must activate them explicitly. Activation checks that the service is active and, for a federated route, that the target peer is active. Suspension immediately makes the route unavailable to new routing-plan requests. Replacing a route resets it to pending.

## Authorization decision

An authenticated partner submits a logical address and message type to `/api/iilp/v1/routing/plan`. The gateway resolves only an active service with an active route, verifies target peer state where relevant, and checks the partner's enabled destination policy against the route destination key and message type. A wildcard policy is supported. Denials fail closed and are audited.

The response is an authorization decision and route descriptor, not a reservation, dispatch, receipt or settlement acknowledgement. It does not expose physical endpoints or grant access to another partner's credentials.

## Operational controls

- Service registration and peer activation remain separate operator-governed trust decisions.
- Route changes always require explicit operator activation.
- Revoke or suspend a peer/service/route to prevent new route-plan authorization.
- Partner destination policy is checked at plan time and remains the partner's authorization boundary.
- Route configuration and authorization outcomes are recorded in the audit log.

## Conformance boundary

Automated tests cover pending-route denial, activation, partner destination/message-type authorization, suspension and migration upgrade. Automated route-plan tests do not establish remote network reachability, local adapter health, final business processing or financial settlement.
