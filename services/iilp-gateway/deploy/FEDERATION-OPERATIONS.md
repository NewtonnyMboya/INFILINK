# IILP federation deployment operations

## Independent gateway instances

Deploy the same Compose project on two independently administered hosts (for example, `gateway-west-01` and `gateway-east-01`). Give each deployment its own PostgreSQL database, database role, `IILP_GATEWAY_ID`, admin secret, token pepper, runtime env file, TLS directory, server certificate and client certificate/key. Do not share a writable database volume or runtime secret file between gateways. Configure PostgreSQL with TLS verification and restrict each database role to its own database.

The Compose file runs one gateway API, one delivery worker and one alert dispatcher against the database URL supplied by that deployment's protected runtime environment file. Put common settings, including `IILP_DATABASE_URL`, `IILP_GATEWAY_ID`, `IILP_ADMIN_KEY` and `IILP_TOKEN_PEPPER`, in `IILP_RUNTIME_ENV_FILE`; put peer tokens, endpoint maps and the federation TLS directory in the worker-only `IILP_FEDERATION_RUNTIME_ENV_FILE`. Compose interpolation is separate from container `env_file` loading: copy `deploy/compose.env.example` to the deployment's Compose `.env` and use it only for non-secret file paths and bind address. Do not duplicate database URLs, gateway IDs or secrets into Compose `.env`. Only the delivery worker receives the outbound federation private key and peer-token environment. Use distinct Compose project names and distinct protected env files. A dedicated federation-only DNS name and reverse-proxy virtual host terminate inbound mTLS; keep the ordinary partner/API hostname separate so partner traffic is not forced to present gateway client certificates.

## Two-gateway deployment preflight

On an operator workstation with OpenSSL and Python 3.10+, run `deploy/preflight-federation-pair.py` with the west/east protected runtime env files, worker-only env files, TLS directories, and each receiver's server certificate/key. The preflight fails closed unless the gateway IDs and PostgreSQL host/port/database tuples are distinct, peer endpoint maps are reciprocal, HTTPS DNS names are distinct, secrets are non-placeholder and sufficiently long, each receiver's CA bundle validates the opposite gateway's client and server certificates for at least 30 days, EKUs and server SANs match, certificate/private-key pairs match, and private-key permissions are restricted. Each gateway's `ca.pem` is used to validate the *remote* peer, not its own locally issued leaf. It prints no secret values. This check does not test network reachability or remote peer activation.

Example (paths are deployment-specific):

```sh
python3 deploy/preflight-federation-pair.py \
  --west-runtime /secure/west/gateway.env --west-worker /secure/west/federation-worker.env \
  --west-tls /secure/west/federation-tls --west-server-cert /secure/west/server.crt --west-server-key /secure/west/server.key \
  --east-runtime /secure/east/gateway.env --east-worker /secure/east/federation-worker.env \
  --east-tls /secure/east/federation-tls --east-server-cert /secure/east/server.crt --east-server-key /secure/east/server.key
```

After preflight, validate Compose interpolation on each host with `docker compose -f compose.production.yaml config --quiet`, then deploy under a unique project name using `docker compose -p infilink-west -f compose.production.yaml up -d --build` (use a different project name on the east host). Confirm `docker compose ps`, `/ready`, worker heartbeat freshness, dispatcher process health and reverse-proxy mTLS before enabling routes.

## Bidirectional staging canary

After both peers are registered and activated, create one protected worker environment file per gateway. Each file must contain that gateway's `IILP_GATEWAY_ID`, one-entry `IILP_FEDERATION_ENDPOINTS` and `IILP_FEDERATION_PEER_TOKENS` JSON maps for the opposite gateway, plus `IILP_FEDERATION_CA_FILE`, `IILP_FEDERATION_CLIENT_CERT_FILE` and `IILP_FEDERATION_CLIENT_KEY_FILE`. Use the actual receiver-issued token and receiver CA bundle. Keep each file owner-only (`chmod 600`) and never commit it.

Run from `services/iilp-gateway` on an operator workstation with network access to both staging federation endpoints:

```sh
.venv/bin/python deploy/run-federation-canary.py \
  --west-env /path/to/west/federation-worker.env \
  --east-env /path/to/east/federation-worker.env \
  --confirm-staging
```

The runner refuses to proceed without explicit staging confirmation. It sends one unique `iilp.canary` message west-to-east and one east-to-west using the production adapter (HTTPS origin validation, public DNS pinning, mTLS client identity, HMAC signature and acknowledgement checks). It then resends each identical message ID with a fresh request nonce and requires a duplicate acknowledgement. Output includes direction and message IDs only; credentials and private-key contents are not printed. Confirm corresponding inbox rows and sender outbox states independently before promotion.

The runner does not provision peers, transfer tokens, install certificates, or verify downstream business processing. A successful result proves live network-level canary acceptance only for the configured endpoints and time of execution.

## Peer enrollment sequence

1. Provision each gateway's certificate identity and issue its server certificate with `serverAuth` EKU and client certificate with `clientAuth` EKU. The `ca.pem` mounted at a gateway is its **inbound trust bundle**: west's bundle must trust the CA that issued east's leaves, and east's bundle must trust the CA that issued west's leaves. With independent roots, these bundles are intentionally reciprocal and different. Protect private keys with owner-only permissions; mount the outbound client key and inbound trust bundle read-only into the delivery-worker container.
2. Before starting the sender worker, run `deploy/validate-federation-client-certs.sh /etc/infilink/federation-tls`; it checks chain trust, clientAuth EKU, 30-day expiry and private-key match. Validate the Nginx server certificate SAN and serverAuth EKU separately against the configured DNS name.
3. On gateway B, register gateway A through the admin API. Transfer the one-time token to A through an approved secret channel. Verify certificate fingerprints out of band, then activate the peer on B. Repeat in the opposite direction if bidirectional traffic is required.
4. Install `deploy/nginx/federation-mtls.conf` as a dedicated federation-only virtual host on each receiver. Point `server_name` to the federation DNS name and set the actual certificate paths. This host exposes only the federation message and handshake paths, requires a trusted client certificate, and rejects all other paths. Keep the ordinary partner/API host separate. The proxy must not forward client-supplied certificate identity headers as trusted application identity.
5. Configure each sender's endpoint and peer-token maps in its protected runtime environment. The sender must use the receiver-issued token for that receiver. Never reuse the token across peers.
6. Bind and activate only the explicitly authorized logical service routes. Submit a canary message and verify the sender delivery status and receiver inbox record.

## Certificate rotation

1. Add the replacement CA to the receiver trust bundle before issuing replacement leaf certificates, if the CA changes.
2. Issue and deploy replacement server/client certificates; validate SAN, EKU, expiry and key match before reload.
3. Reload Nginx and restart/recreate the gateway/worker containers to load new client material. Verify a successful canary in both directions.
4. Remove the old CA only after all peers have rotated and verification succeeds. Restart/reload the receiving TLS terminator with a bundle containing only the replacement CA, then prove an old client certificate fails the mTLS handshake while the replacement certificate still succeeds. Revoke peer HMAC credentials independently when a gateway is decommissioned or compromised. Certificate rotation does not rotate application peer tokens.
5. Record the old/new certificate fingerprints, trust-bundle version, reload time, and both positive and negative handshake results. Keep a rollback bundle protected and time-bounded; do not restore the retired CA without an incident/change approval.

## Revocation and failure handling

- Revoke the peer in the receiving gateway to immediately reject subsequent application requests; revoke/replace its client certificate at the CA/proxy layer as a separate action.
- A sender retries transient delivery failures through the existing durable outbox. Receiver inbox uniqueness makes repeated identical message IDs idempotent. A lost acknowledgement should result in a duplicate acknowledgement on retry, not a second inbox row.
- Monitor `/ready`, worker heartbeats, pending/failed delivery jobs, alert-dispatcher health, certificate expiry and Nginx TLS verification failures. Alert on stale worker heartbeats and repeated federation failures.
- A 202 acknowledgement means durable remote inbox receipt only; it is not downstream business completion or payment settlement.

## Pre-production checklist

- [ ] Two separately provisioned hosts and PostgreSQL databases
- [ ] Unique gateway IDs, admin keys, token peppers and database roles
- [ ] Inbound mTLS enforced at both reverse proxies
- [ ] Outbound client certificates and CA bundles mounted read-only
- [ ] Peer fingerprints verified out of band and peers activated by operators
- [ ] Bidirectional canary runner passes in both directions with duplicate retry acknowledgement
- [ ] Retry-after-lost-ack, duplicate and peer revocation tests pass
- [ ] Certificate renewal and old-CA removal rehearsed
- [ ] Backups, restore tests, monitoring and incident contacts established
