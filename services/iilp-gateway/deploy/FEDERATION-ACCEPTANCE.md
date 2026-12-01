# IILP federation acceptance testing

This test plan separates transport/process acceptance from durable two-database worker recovery. Run it before a staging promotion and after changes to the federation adapter, inbox schema, delivery worker, or peer lifecycle.

## 1. Isolated process-boundary transport test

From `services/iilp-gateway`, run:

```sh
.venv/bin/python -m pytest -q tests/test_federation_process.py
```

The test creates a temporary CA, server certificate and client certificate; starts a receiver Uvicorn process with mandatory client-certificate verification and a temporary SQLite database; and starts a distinct sender Python process using the production `federation_adapter.send_delivery` signing and acknowledgement logic. Only the test transport dialer is replaced to allow loopback and an ephemeral port. The production adapter's HTTPS-origin policy, public-DNS restriction and port-443 restriction are not weakened.

Acceptance assertions cover authenticated delivery, durable inbox persistence across receiver restart, idempotent duplicate delivery, and peer revocation preventing a subsequent inbox write. This test uses SQLite for a disposable receiver and does not claim PostgreSQL or separate-host deployment.

## 2. Independent PostgreSQL database and worker recovery test

Provision two disposable PostgreSQL databases. Both names must end in `_test`; never point this test at a production database. The sender and receiver URLs must identify separate databases:

```sh
export IILP_TEST_POSTGRES_URL='postgresql://test_user@127.0.0.1:5432/iilp_sender_test'
export IILP_TEST_POSTGRES_PEER_URL='postgresql://test_user@127.0.0.1:5432/iilp_receiver_test'
.venv/bin/python -m pytest -q tests/test_federated_worker_recovery.py
```

The test creates isolated schemas in each database, initializes each gateway independently, then exercises a real delivery worker process. It verifies that a stopped receiver causes a durable sender outbox retry; after the receiver starts, the retry is acknowledged and the sender job becomes delivered. It then simulates a sender-worker crash after the receiver has committed its inbox row but before the sender marks the outbox job delivered. After the lease expires, a fresh worker retries; the sender reaches `delivered` while the receiver retains exactly one inbox row.

For a full suite with both federation integration paths enabled:

```sh
.venv/bin/python -m pytest -q
```

Set both environment variables in the same shell before running the full suite. If the peer URL is omitted, the separate-PostgreSQL recovery test is intentionally skipped; record that as an incomplete acceptance run, not a pass.


## 3. Live staging bidirectional canary

Once two independently hosted gateways are deployed, peers are mutually enrolled, and protected worker env files are available to the operator workstation, run:

```sh
.venv/bin/python deploy/run-federation-canary.py \
  --west-env /path/to/west/federation-worker.env \
  --east-env /path/to/east/federation-worker.env \
  --confirm-staging
```

The runner performs one authenticated message and one same-ID retry in each direction, requiring accepted and duplicate acknowledgements. It uses the production federation adapter and never prints tokens. Keep env files mode 0600. A pass is evidence of a real endpoint exchange only when the files point to independently hosted staging gateways; a local or mocked invocation is not deployment evidence.

## 4. Certificate CA overlap and retirement

Run the real TLS-handshake rotation test:

```sh
.venv/bin/python -m pytest -q tests/test_federation_adapter.py::test_mtls_certificate_rotation_accepts_old_and_new_client_cas_during_overlap
```

The test creates independent old and replacement CAs and client certificates. It first proves both client identities are accepted while the receiver trusts the overlap bundle. It then restarts the receiver with a trust context containing only the replacement CA, proves the old client certificate fails during the mTLS handshake, and proves the replacement client certificate still succeeds. This is a local TLS acceptance test; production proxy reload behavior and certificate issuance still require staging rehearsal.

## 5. Evidence boundary and promotion gate

A passing local run demonstrates process isolation, TLS client-certificate enforcement, application peer authentication, durable database behavior, retry, and inbox idempotency within the test environment. It does **not** establish independent physical hosts, public DNS, production CA issuance, externally managed secrets, production database isolation, container supervision, monitoring delivery, backup recovery, or operational readiness.

Before production promotion, complete the deployment checklist in `FEDERATION-OPERATIONS.md` on two independently administered hosts and attach evidence for DNS/TLS validation, database isolation, bidirectional canaries, worker/dispatcher supervision, alert routing, restore rehearsal, and incident ownership.
