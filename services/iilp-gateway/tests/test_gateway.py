import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timezone

from fastapi.testclient import TestClient

import app as gateway
import database
import pytest


def setup_client(tmp_path, monkeypatch):
    # Force every test onto its own SQLite database; never connect to live Neon.
    monkeypatch.setattr(database, "IS_POSTGRES", False)
    monkeypatch.setattr(database, "DATABASE_URL", "")
    import delivery_worker
    monkeypatch.setattr(delivery_worker, "IS_POSTGRES", False)
    monkeypatch.setattr(gateway, "DB_PATH", str(tmp_path / "test.sqlite3"))
    monkeypatch.setattr(gateway, "ADMIN_KEY", "A" * 48)
    monkeypatch.setattr(gateway, "TOKEN_PEPPER", "P" * 48)
    gateway.init_db()
    return TestClient(gateway.app)


def signed_post(client, token, message, nonce=None, timestamp=None, signature_override=None):
    raw = json.dumps(message, separators=(",", ":")).encode()
    timestamp = str(int(time.time()) if timestamp is None else timestamp)
    nonce = nonce or secrets.token_urlsafe(18)
    canonical = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + raw
    signature = hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()
    if signature_override is not None:
        signature = signature_override
    headers = {
        "Authorization": f"Bearer {token}",
        "X-IILP-Timestamp": timestamp,
        "X-IILP-Nonce": nonce,
        "X-IILP-Signature": signature,
    }
    return client.post("/api/iilp/v1/partner/messages", content=raw, headers=headers)


def register(client, partner_id, name):
    response = client.post(
        "/api/iilp/v1/partners",
        headers={"Authorization": "Bearer " + "A" * 48},
        json={"partner_id": partner_id, "display_name": name},
    )
    assert response.status_code == 201
    token = response.json()["api_token"]
    for destination in ("infilink-core", "core", "approved-adapter"):
        configured = client.post(
            f"/api/iilp/v1/partners/{partner_id}/destinations",
            headers={"Authorization": "Bearer " + "A" * 48},
            json={"destination_key": destination, "allowed_message_types": ["*"]},
        )
        assert configured.status_code == 201, configured.text
    return token


def configure_test_destination(client, partner_id, destination, message_types=None):
    response = client.post(
        f"/api/iilp/v1/partners/{partner_id}/destinations",
        headers={"Authorization": "Bearer " + "A" * 48},
        json={"destination_key": destination, "allowed_message_types": message_types or ["*"]},
    )
    assert response.status_code == 201, response.text


def test_partner_message_is_private_and_revocable(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    token_a = register(client, "partner-a", "Partner A")
    token_b = register(client, "partner-b", "Partner B")

    message = {
        "messageId": "message-0001",
        "destination": "infilink-core",
        "messageType": "invoice.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"invoice": "INV-1"},
    }
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    accepted = signed_post(client, token_a, message)
    assert accepted.status_code == 201
    assert accepted.json()["partner_id"] == "partner-a"

    duplicate = signed_post(client, token_a, message)
    assert duplicate.status_code == 409

    own = client.get("/api/iilp/v1/partner/messages", headers=headers_a)
    other = client.get("/api/iilp/v1/partner/messages", headers=headers_b)
    assert len(own.json()["messages"]) == 1
    assert other.json()["messages"] == []

    revoked = client.post(
        "/api/iilp/v1/partners/partner-a/revoke",
        headers={"Authorization": "Bearer " + "A" * 48},
    )
    assert revoked.status_code == 200
    denied = client.get("/api/iilp/v1/partner/messages", headers=headers_a)
    assert denied.status_code == 401


def test_destination_and_message_type_authorization(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-policy", "Policy Partner")
    message = {
        "messageId": "policy-message-001",
        "destination": "unknown-destination",
        "messageType": "invoice.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {},
    }
    denied_destination = signed_post(client, token, message)
    assert denied_destination.status_code == 403

    configured = client.post(
        "/api/iilp/v1/partners/partner-policy/destinations",
        headers={"Authorization": "Bearer " + "A" * 48},
        json={"destination_key": "unknown-destination", "allowed_message_types": ["invoice.created"]},
    )
    assert configured.status_code == 201
    denied_type = signed_post(client, token, {**message, "messageId": "policy-message-002",
                                               "messageType": "invoice.cancelled"})
    assert denied_type.status_code == 403
    allowed = signed_post(client, token, {**message, "messageId": "policy-message-003"})
    assert allowed.status_code == 201


def test_admin_authentication_required(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    response = client.get("/api/iilp/v1/partners")
    assert response.status_code == 401


def test_health_is_public(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"



def test_signed_request_rejects_missing_invalid_stale_and_replayed_signatures(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-sign", "Signed Partner")
    message = {
        "messageId": "message-sign-01",
        "destination": "infilink-core",
        "messageType": "invoice.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"invoice": "INV-SIGN"},
    }
    raw = json.dumps(message, separators=(",", ":")).encode()
    auth = {"Authorization": f"Bearer {token}"}
    missing = client.post("/api/iilp/v1/partner/messages", content=raw, headers=auth)
    assert missing.status_code == 401

    invalid = signed_post(client, token, message, signature_override="0" * 64)
    assert invalid.status_code == 401

    stale = signed_post(client, token, message, timestamp=int(time.time()) - 10000)
    assert stale.status_code == 401

    nonce = secrets.token_urlsafe(18)
    first = signed_post(client, token, message, nonce=nonce)
    assert first.status_code == 201
    replay = signed_post(client, token, message, nonce=nonce)
    assert replay.status_code == 409



def test_partner_rate_limit_and_daily_quota(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    response = client.post(
        "/api/iilp/v1/partners",
        headers={"Authorization": "Bearer " + "A" * 48},
        json={"partner_id": "partner-limits", "display_name": "Limited Partner",
              "rate_limit_per_minute": 10, "daily_quota": 1},
    )
    assert response.status_code == 201
    token = response.json()["api_token"]
    configure_test_destination(client, "partner-limits", "infilink-core")

    def message(message_id):
        return {
            "messageId": message_id,
            "destination": "infilink-core",
            "messageType": "test.event",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": {"test": True},
        }

    first = signed_post(client, token, message("quota-msg-0001"))
    assert first.status_code == 201
    second = signed_post(client, token, message("quota-msg-0002"))
    assert second.status_code == 429
    assert "daily message quota" in second.json()["detail"].lower()

    events = client.get("/api/iilp/v1/audit", headers={"Authorization": "Bearer " + "A" * 48})
    assert events.status_code == 200
    kinds = [event["event_type"] for event in events.json()["events"]]
    assert "partner.registered" in kinds
    assert "message.accepted" in kinds
    assert "message.daily_quota" in kinds


def test_partner_rate_limit_enforced(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    response = client.post(
        "/api/iilp/v1/partners",
        headers={"Authorization": "Bearer " + "A" * 48},
        json={"partner_id": "partner-rate", "display_name": "Rate Limited",
              "rate_limit_per_minute": 1, "daily_quota": 20},
    )
    token = response.json()["api_token"]
    configure_test_destination(client, "partner-rate", "core")
    first = signed_post(client, token, {
        "messageId": "rate-msg-0001", "destination": "core", "messageType": "test",
        "timestamp": datetime.now(timezone.utc).isoformat(), "payload": {}
    })
    assert first.status_code == 201
    second = signed_post(client, token, {
        "messageId": "rate-msg-0002", "destination": "core", "messageType": "test",
        "timestamp": datetime.now(timezone.utc).isoformat(), "payload": {}
    })
    assert second.status_code == 429
    assert "rate limit" in second.json()["detail"].lower()

def test_message_is_atomically_enqueued_for_delivery(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-queue", "Queue Partner")
    message = {
        "messageId": "queue-message-001",
        "destination": "infilink-core",
        "messageType": "invoice.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"invoice": "INV-QUEUE"},
    }
    accepted = signed_post(client, token, message)
    assert accepted.status_code == 201

    jobs = client.get(
        "/api/iilp/v1/delivery-jobs",
        headers={"Authorization": "Bearer " + "A" * 48},
    )
    assert jobs.status_code == 200
    assert len(jobs.json()["jobs"]) == 1
    job = jobs.json()["jobs"][0]
    assert job["partner_id"] == "partner-queue"
    assert job["message_id"] == "queue-message-001"
    assert job["status"] == "pending"
    assert job["attempt_count"] == 0

def test_delivery_worker_marks_acknowledged_job_delivered(tmp_path, monkeypatch):
    import delivery_worker

    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-worker", "Worker Partner")
    accepted = signed_post(client, token, {
        "messageId": "worker-message-001",
        "destination": "approved-adapter",
        "messageType": "test.event",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"safe": True},
    })
    assert accepted.status_code == 201

    delivered = []
    assert delivery_worker.process_one(lambda job: delivered.append(job))
    assert delivered[0]["message_id"] == "worker-message-001"
    jobs = client.get("/api/iilp/v1/delivery-jobs",
                      headers={"Authorization": "Bearer " + "A" * 48})
    assert jobs.json()["jobs"][0]["status"] == "delivered"


def test_delivery_worker_retries_failed_delivery(tmp_path, monkeypatch):
    import delivery_worker

    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-retry", "Retry Partner")
    accepted = signed_post(client, token, {
        "messageId": "retry-message-001",
        "destination": "approved-adapter",
        "messageType": "test.event",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"safe": True},
    })
    assert accepted.status_code == 201

    monkeypatch.setattr(delivery_worker, "MAX_ATTEMPTS", 3)
    assert delivery_worker.process_one(lambda job: (_ for _ in ()).throw(TimeoutError()))
    jobs = client.get("/api/iilp/v1/delivery-jobs?status=pending",
                      headers={"Authorization": "Bearer " + "A" * 48})
    job = jobs.json()["jobs"][0]
    assert job["attempt_count"] == 1
    assert job["last_error"] == "TimeoutError: delivery adapter failed"



def test_delivery_worker_fences_reclaimed_job_and_renews_lease(tmp_path, monkeypatch):
    import delivery_worker
    from datetime import timedelta

    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-fence", "Fencing Partner")
    accepted = signed_post(client, token, {
        "messageId": "fence-message-001",
        "destination": "approved-adapter",
        "messageType": "test.event",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"safe": True},
    })
    assert accepted.status_code == 201

    first = delivery_worker.claim_one()
    assert first and first["lease_token"]
    assert delivery_worker.renew_lease(first["job_id"], first["lease_token"])

    with gateway.connect_db() as conn:
        conn.execute(
            "UPDATE delivery_jobs SET lease_expires_at=? WHERE id=?",
            ((datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(), first["job_id"]),
        )
    second = delivery_worker.claim_one()
    assert second and second["lease_token"] != first["lease_token"]
    assert not delivery_worker.renew_lease(first["job_id"], first["lease_token"])
    assert not delivery_worker._mark_delivered(first)

    with gateway.connect_db() as conn:
        row = conn.execute(
            "SELECT status, lease_token, attempt_count FROM delivery_jobs WHERE id=?",
            (first["job_id"],),
        ).fetchone()
    assert row["status"] == "processing"
    assert row["lease_token"] == second["lease_token"]
    assert row["attempt_count"] == 2


def test_delivery_worker_recovers_expired_claim_after_worker_crash(tmp_path, monkeypatch):
    import delivery_worker
    from datetime import timedelta

    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-crash", "Crash Recovery Partner")
    accepted = signed_post(client, token, {
        "messageId": "crash-message-001",
        "destination": "approved-adapter",
        "messageType": "test.event",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"safe": True},
    })
    assert accepted.status_code == 201

    abandoned = delivery_worker.claim_one()
    with gateway.connect_db() as conn:
        conn.execute(
            "UPDATE delivery_jobs SET lease_expires_at=? WHERE id=?",
            ((datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(), abandoned["job_id"]),
        )
    recovered = delivery_worker.claim_one()
    assert recovered["job_id"] == abandoned["job_id"]
    assert recovered["attempt"] == abandoned["attempt"] + 1
    assert recovered["lease_token"] != abandoned["lease_token"]


def test_readiness_and_operational_metrics(tmp_path, monkeypatch):
    import delivery_worker

    client = setup_client(tmp_path, monkeypatch)
    ready = client.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["status"] == "ready"
    delivery_worker.record_worker_heartbeat("running")
    metrics = client.get(
        "/api/iilp/v1/operations/metrics",
        headers={"Authorization": "Bearer " + "A" * 48},
    )
    assert metrics.status_code == 200
    assert metrics.json()["queue"] == {
        "pending": 0, "processing": 0, "delivered": 0, "failed": 0
    }
    assert len(metrics.json()["workers"]) == 1
    assert metrics.json()["workers"][0]["status"] == "running"


def test_operator_can_retry_only_failed_delivery_jobs(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-operator", "Operator Retry Partner")
    accepted = signed_post(client, token, {
        "messageId": "operator-retry-001",
        "destination": "approved-adapter",
        "messageType": "test.event",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"safe": True},
    })
    assert accepted.status_code == 201
    with gateway.connect_db() as conn:
        conn.execute(
            """UPDATE delivery_jobs SET status='failed', attempt_count=8, last_error='permanent failure'
               WHERE partner_id=? AND message_id=?""",
            ("partner-operator", "operator-retry-001"),
        )
    retry = client.post(
        "/api/iilp/v1/delivery-jobs/1/retry",
        headers={"Authorization": "Bearer " + "A" * 48},
    )
    assert retry.status_code == 200
    assert retry.json()["status"] == "pending"
    assert retry.json()["attempt_count"] == 0
    again = client.post(
        "/api/iilp/v1/delivery-jobs/1/retry",
        headers={"Authorization": "Bearer " + "A" * 48},
    )
    assert again.status_code == 409


def test_usage_counter_is_atomic_under_concurrent_writers(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-concurrent", "Concurrent Partner")
    # Ensure the partner exists before independent connections race on one window.
    import database as db_module

    db_path = str(tmp_path / "test.sqlite3")

    def increment(_):
        with db_module.connect_db(db_path) as conn:
            return db_module.increment_usage(conn, "partner-concurrent", "minute", "test-window")

    with ThreadPoolExecutor(max_workers=12) as pool:
        counts = list(pool.map(increment, range(48)))

    assert sorted(counts) == list(range(1, 49))
    assert token



def test_sqlite_schema_migration_baseline_is_recorded_once(tmp_path, monkeypatch):
    db_path = str(tmp_path / "migration.sqlite3")
    monkeypatch.setattr(database, "IS_POSTGRES", False)
    monkeypatch.setattr(database, "DATABASE_URL", "")
    database.init_db(db_path)
    database.init_db(db_path)
    with database.connect_db(db_path) as conn:
        rows = conn.execute(
            "SELECT version, name FROM schema_migrations ORDER BY version"
        ).fetchall()
    assert [(row["version"], row["name"]) for row in rows] == [
        (1, "baseline_existing_schema"),
        (2, "delivery_job_explicit_lease"),
        (3, "delivery_job_claim_fencing"),
        (4, "worker_heartbeat_registry"),
        (5, "partner_destination_authorization"),
        (6, "alert_notification_outbox"),
        (7, "iilp_browser_name_registry"),
    ]


def test_sqlite_existing_schema_is_adopted_without_data_loss(tmp_path, monkeypatch):
    db_path = str(tmp_path / "legacy.sqlite3")
    monkeypatch.setattr(database, "IS_POSTGRES", False)
    monkeypatch.setattr(database, "DATABASE_URL", "")
    database.init_db(db_path)
    with database.connect_db(db_path) as conn:
        conn.execute(
            """INSERT INTO partners
               (partner_id, display_name, token_hash, status, created_at)
               VALUES (?, ?, ?, 'active', ?)""",
            ("legacy-partner", "Legacy", "hash", "2026-01-01T00:00:00Z"),
        )
        conn.execute("DELETE FROM schema_migrations")
    database.init_db(db_path)
    with database.connect_db(db_path) as conn:
        partner = conn.execute(
            "SELECT display_name FROM partners WHERE partner_id = ?",
            ("legacy-partner",),
        ).fetchone()
        migration = conn.execute(
            "SELECT version FROM schema_migrations WHERE version = 1"
        ).fetchone()
    assert partner["display_name"] == "Legacy"
    assert migration is not None



def test_sqlite_migrations_are_atomic_on_failure(tmp_path, monkeypatch):
    db_path = str(tmp_path / "migration-rollback.sqlite3")
    monkeypatch.setattr(database, "IS_POSTGRES", False)
    monkeypatch.setattr(database, "DATABASE_URL", "")
    database.init_db(db_path)

    def broken_upgrade(conn):
        conn.execute("CREATE TABLE migration_partial_probe (id INTEGER PRIMARY KEY)")
        raise RuntimeError("simulated migration failure")

    with pytest.raises(RuntimeError, match="simulated migration failure"):
        with database.connect_db(db_path) as conn:
            database.apply_migrations(
                conn, ((8, "simulated_failure", broken_upgrade),)
            )

    with database.connect_db(db_path) as conn:
        tables = {
            row["name"] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        versions = [
            row["version"] for row in conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            ).fetchall()
        ]
    assert "migration_partial_probe" not in tables
    assert versions == [1, 2, 3, 4, 5, 6, 7]


def test_sqlite_migration_runner_rejects_version_gaps(tmp_path, monkeypatch):
    db_path = str(tmp_path / "migration-gap.sqlite3")
    monkeypatch.setattr(database, "IS_POSTGRES", False)
    monkeypatch.setattr(database, "DATABASE_URL", "")
    database.init_db(db_path)
    with pytest.raises(RuntimeError, match="Missing migration 8"):
        with database.connect_db(db_path) as conn:
            database.apply_migrations(conn, ((9, "gap", lambda conn: None),))



def test_iilp_to_https_adapter_to_worker_delivery_cycle(tmp_path, monkeypatch):
    """Exercise API enqueue, worker claim, adapter contract and correlated receiver ack."""
    import https_adapter
    import delivery_worker

    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-e2e", "End-to-end Partner")
    accepted = signed_post(client, token, {
        "messageId": "e2e-message-001",
        "destination": "approved-adapter",
        "messageType": "invoice.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"invoiceId": "INV-E2E"},
    })
    assert accepted.status_code == 201

    monkeypatch.setenv(
        "IILP_DESTINATION_ENDPOINTS",
        json.dumps({"approved-adapter": "https://receiver.example.test/iilp/messages"}),
    )
    monkeypatch.setenv("IILP_ALLOWED_DESTINATION_HOSTS", "receiver.example.test")
    monkeypatch.setenv("IILP_DELIVERY_HTTP_TIMEOUT_SECONDS", "5")
    received = []

    def controlled_receiver(url, body, headers, timeout):
        request = json.loads(body)
        received.append((url, request, headers, timeout))
        return 200, json.dumps({
            "messageId": request["messageId"],
            "status": "delivered",
        }).encode("utf-8")

    monkeypatch.setattr(https_adapter, "_post_https", controlled_receiver)
    assert delivery_worker.process_one(https_adapter.send_delivery)

    assert len(received) == 1
    url, request, headers, timeout = received[0]
    assert url == "https://receiver.example.test/iilp/messages"
    assert request["messageId"] == "e2e-message-001"
    assert request["partnerId"] == "partner-e2e"
    assert request["messageType"] == "invoice.created"
    assert request["payload"] == {"invoiceId": "INV-E2E"}
    assert headers["X-IILP-Message-ID"] == "e2e-message-001"
    assert headers["Idempotency-Key"]
    assert timeout == 5

    jobs = client.get(
        "/api/iilp/v1/delivery-jobs?status=delivered",
        headers={"Authorization": "Bearer " + "A" * 48},
    )
    assert jobs.status_code == 200
    assert len(jobs.json()["jobs"]) == 1
    assert jobs.json()["jobs"][0]["message_id"] == "e2e-message-001"
    assert jobs.json()["jobs"][0]["status"] == "delivered"


def _start_iilp_tls_test_receiver(tmp_path, monkeypatch, certificate_hostname):
    """Start a real local TLS receiver; all network-policy overrides stay test-local."""
    import https_adapter
    import http.server
    import socket
    import ssl
    import subprocess
    import threading

    cert = tmp_path / "iilp-receiver-cert.pem"
    key = tmp_path / "iilp-receiver-key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", f"/CN={certificate_hostname}",
            "-addext", f"subjectAltName=DNS:{certificate_hostname}",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append((self.path, json.loads(body), self.headers.get("Idempotency-Key")))
            payload = json.dumps({
                "messageId": "e2e-tls-message-001",
                "status": "delivered",
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    trusted_client_context = ssl.create_default_context(cafile=str(cert))
    real_create_connection = socket.create_connection

    def route_test_address(address, timeout=None, source_address=None):
        host, port = address
        if host == "203.0.113.10":
            return real_create_connection(server.server_address, timeout, source_address)
        return real_create_connection(address, timeout, source_address)

    monkeypatch.setattr(https_adapter, "_HTTPS_PORT", server.server_address[1])
    monkeypatch.setattr(
        https_adapter,
        "_public_addresses",
        lambda host, port: ["203.0.113.10"],
    )
    monkeypatch.setattr(https_adapter.socket, "create_connection", route_test_address)
    monkeypatch.setattr(
        https_adapter.ssl, "create_default_context", lambda: trusted_client_context
    )
    return server, thread, received


def test_iilp_worker_delivers_through_real_tls_receiver(tmp_path, monkeypatch):
    """Exercise signed API submission through worker and a real local TLS handshake."""
    import https_adapter
    import delivery_worker

    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-real-tls", "Real TLS Partner")
    accepted = signed_post(client, token, {
        "messageId": "e2e-tls-message-001",
        "destination": "approved-adapter",
        "messageType": "invoice.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"invoiceId": "INV-TLS"},
    })
    assert accepted.status_code == 201

    monkeypatch.setenv(
        "IILP_DESTINATION_ENDPOINTS",
        json.dumps({"approved-adapter": "https://receiver.example.test/iilp/messages"}),
    )
    monkeypatch.setenv("IILP_ALLOWED_DESTINATION_HOSTS", "receiver.example.test")
    monkeypatch.setenv("IILP_DELIVERY_HTTP_TIMEOUT_SECONDS", "5")
    server, thread, received = _start_iilp_tls_test_receiver(
        tmp_path, monkeypatch, "receiver.example.test"
    )
    try:
        assert delivery_worker.process_one(https_adapter.send_delivery)
        assert len(received) == 1
        path, request, idempotency_key = received[0]
        assert path == "/iilp/messages"
        assert request["messageId"] == "e2e-tls-message-001"
        assert request["partnerId"] == "partner-real-tls"
        assert request["payload"] == {"invoiceId": "INV-TLS"}
        assert idempotency_key

        jobs = client.get(
            "/api/iilp/v1/delivery-jobs?status=delivered",
            headers={"Authorization": "Bearer " + "A" * 48},
        )
        assert jobs.status_code == 200
        assert len(jobs.json()["jobs"]) == 1
        assert jobs.json()["jobs"][0]["message_id"] == "e2e-tls-message-001"
        assert jobs.json()["jobs"][0]["status"] == "delivered"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_iilp_worker_retries_when_tls_hostname_verification_fails(tmp_path, monkeypatch):
    """A trusted but wrong-host certificate must fail delivery and enter retry flow."""
    import https_adapter
    import delivery_worker

    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-tls-retry", "TLS Retry Partner")
    accepted = signed_post(client, token, {
        "messageId": "e2e-tls-retry-001",
        "destination": "approved-adapter",
        "messageType": "invoice.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"invoiceId": "INV-TLS-RETRY"},
    })
    assert accepted.status_code == 201

    monkeypatch.setenv(
        "IILP_DESTINATION_ENDPOINTS",
        json.dumps({"approved-adapter": "https://receiver.example.test/iilp/messages"}),
    )
    monkeypatch.setenv("IILP_ALLOWED_DESTINATION_HOSTS", "receiver.example.test")
    monkeypatch.setenv("IILP_DELIVERY_HTTP_TIMEOUT_SECONDS", "5")
    server, thread, received = _start_iilp_tls_test_receiver(
        tmp_path, monkeypatch, "wrong-host.example.test"
    )
    try:
        assert delivery_worker.process_one(https_adapter.send_delivery)
        assert received == []
        jobs = client.get(
            "/api/iilp/v1/delivery-jobs?status=pending",
            headers={"Authorization": "Bearer " + "A" * 48},
        )
        assert jobs.status_code == 200
        assert len(jobs.json()["jobs"]) == 1
        job = jobs.json()["jobs"][0]
        assert job["message_id"] == "e2e-tls-retry-001"
        assert job["status"] == "pending"
        assert job["attempt_count"] == 1
        assert "AdapterDeliveryError" in job["last_error"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _enqueue_resilience_test_message(tmp_path, monkeypatch, partner_id, message_id):
    import delivery_worker

    monkeypatch.setenv(
        "IILP_DESTINATION_ENDPOINTS",
        json.dumps({"approved-adapter": "https://receiver.example.test/iilp/messages"}),
    )
    monkeypatch.setenv("IILP_ALLOWED_DESTINATION_HOSTS", "receiver.example.test")
    monkeypatch.setenv("IILP_DELIVERY_HTTP_TIMEOUT_SECONDS", "5")
    client = setup_client(tmp_path, monkeypatch)
    token = register(client, partner_id, "Resilience Test Partner")
    accepted = signed_post(client, token, {
        "messageId": message_id,
        "destination": "approved-adapter",
        "messageType": "invoice.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"invoiceId": "INV-RESILIENCE"},
    })
    assert accepted.status_code == 201
    return client, delivery_worker


def _make_delivery_job_due(job_id):
    with gateway.connect_db() as conn:
        conn.execute(
            "UPDATE delivery_jobs SET available_at=? WHERE id=?",
            (datetime.now(timezone.utc).isoformat(), job_id),
        )


def test_delivery_worker_retries_transport_timeout_and_recovers(tmp_path, monkeypatch):
    import https_adapter

    client, worker = _enqueue_resilience_test_message(
        tmp_path, monkeypatch, "partner-timeout-recovery", "timeout-recovery-001"
    )
    monkeypatch.setattr(worker, "MAX_ATTEMPTS", 3)
    monkeypatch.setattr(
        https_adapter, "_post_https",
        lambda *args: (_ for _ in ()).throw(https_adapter.AdapterDeliveryError("HTTPS delivery failed")),
    )
    assert worker.process_one(https_adapter.send_delivery)

    pending = client.get(
        "/api/iilp/v1/delivery-jobs?status=pending",
        headers={"Authorization": "Bearer " + "A" * 48},
    ).json()["jobs"]
    assert len(pending) == 1
    assert pending[0]["attempt_count"] == 1
    assert pending[0]["last_error"].startswith("AdapterDeliveryError:")
    _make_delivery_job_due(pending[0]["id"])

    monkeypatch.setattr(
        https_adapter, "_post_https",
        lambda *args: (200, b'{"messageId":"timeout-recovery-001","status":"delivered"}'),
    )
    assert worker.process_one(https_adapter.send_delivery)
    delivered = client.get(
        "/api/iilp/v1/delivery-jobs?status=delivered",
        headers={"Authorization": "Bearer " + "A" * 48},
    ).json()["jobs"]
    assert len(delivered) == 1
    assert delivered[0]["attempt_count"] == 2


def test_delivery_worker_retries_connection_refusal(tmp_path, monkeypatch):
    import https_adapter

    client, worker = _enqueue_resilience_test_message(
        tmp_path, monkeypatch, "partner-connection-refused", "connection-refused-001"
    )
    monkeypatch.setattr(
        https_adapter, "_post_https",
        lambda *args: (_ for _ in ()).throw(https_adapter.AdapterDeliveryError("HTTPS delivery failed")),
    )
    assert worker.process_one(https_adapter.send_delivery)
    jobs = client.get(
        "/api/iilp/v1/delivery-jobs?status=pending",
        headers={"Authorization": "Bearer " + "A" * 48},
    ).json()["jobs"]
    assert len(jobs) == 1
    assert jobs[0]["attempt_count"] == 1
    assert jobs[0]["message_id"] == "connection-refused-001"


def test_delivery_worker_retries_malformed_provider_acknowledgement(tmp_path, monkeypatch):
    import https_adapter

    client, worker = _enqueue_resilience_test_message(
        tmp_path, monkeypatch, "partner-malformed-ack", "malformed-ack-001"
    )
    monkeypatch.setattr(
        https_adapter, "_post_https",
        lambda *args: (200, b'{"messageId":"wrong-id","status":"delivered"}'),
    )
    assert worker.process_one(https_adapter.send_delivery)
    jobs = client.get(
        "/api/iilp/v1/delivery-jobs?status=pending",
        headers={"Authorization": "Bearer " + "A" * 48},
    ).json()["jobs"]
    assert len(jobs) == 1
    assert jobs[0]["attempt_count"] == 1
    assert jobs[0]["last_error"].startswith("AdapterDeliveryError:")


def test_delivery_worker_marks_job_failed_after_retry_budget(tmp_path, monkeypatch):
    import https_adapter

    client, worker = _enqueue_resilience_test_message(
        tmp_path, monkeypatch, "partner-retry-exhaustion", "retry-exhaustion-001"
    )
    monkeypatch.setattr(worker, "MAX_ATTEMPTS", 2)
    monkeypatch.setattr(
        https_adapter, "_post_https",
        lambda *args: (_ for _ in ()).throw(https_adapter.AdapterDeliveryError("HTTPS delivery failed")),
    )

    assert worker.process_one(https_adapter.send_delivery)
    pending = client.get(
        "/api/iilp/v1/delivery-jobs?status=pending",
        headers={"Authorization": "Bearer " + "A" * 48},
    ).json()["jobs"]
    assert len(pending) == 1
    _make_delivery_job_due(pending[0]["id"])

    assert worker.process_one(https_adapter.send_delivery)
    failed = client.get(
        "/api/iilp/v1/delivery-jobs?status=failed",
        headers={"Authorization": "Bearer " + "A" * 48},
    ).json()["jobs"]
    assert len(failed) == 1
    assert failed[0]["attempt_count"] == 2
    assert failed[0]["message_id"] == "retry-exhaustion-001"


def test_operations_metrics_report_destination_rates_retry_exhaustion_and_alerts(tmp_path, monkeypatch):
    from datetime import timedelta
    import delivery_worker

    monkeypatch.setenv("IILP_ALERT_PENDING_AGE_SECONDS", "60")
    monkeypatch.setenv("IILP_ALERT_WORKER_STALE_SECONDS", "30")
    monkeypatch.setenv("IILP_ALERT_MIN_SUCCESS_RATE", "0.90")
    client = setup_client(tmp_path, monkeypatch)
    token = register(client, "partner-observability", "Observability Partner")

    for index in range(5):
        message_id = f"observability-completed-{index:03d}"
        accepted = signed_post(client, token, {
            "messageId": message_id,
            "destination": "approved-adapter",
            "messageType": "invoice.created",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": {"sequence": index},
        })
        assert accepted.status_code == 201
        state = "failed" if index == 4 else "delivered"
        attempts = 8 if state == "failed" else (2 if index == 1 else 1)
        with gateway.connect_db() as conn:
            conn.execute(
                """UPDATE delivery_jobs
                   SET status=?, attempt_count=?, updated_at=?
                   WHERE partner_id=? AND message_id=?""",
                (state, attempts, datetime.now(timezone.utc).isoformat(),
                 "partner-observability", message_id),
            )

    pending_id = "observability-pending-001"
    accepted = signed_post(client, token, {
        "messageId": pending_id,
        "destination": "core",
        "messageType": "invoice.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"sequence": 99},
    })
    assert accepted.status_code == 201
    old = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    with gateway.connect_db() as conn:
        conn.execute(
            "UPDATE delivery_jobs SET created_at=?, available_at=? WHERE partner_id=? AND message_id=?",
            (old, old, "partner-observability", pending_id),
        )
    delivery_worker.record_worker_heartbeat("running")
    with gateway.connect_db() as conn:
        conn.execute(
            "UPDATE worker_heartbeats SET last_seen_at=?",
            ((datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),),
        )

    response = client.get(
        "/api/iilp/v1/operations/metrics",
        headers={"Authorization": "Bearer " + "A" * 48},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["retry_exhausted_jobs"] == 1
    assert data["delivery_24h"]["completed"] == 5
    assert data["delivery_24h"]["success_rate"] == 0.8

    by_destination = {item["destination"]: item for item in data["destinations"]}
    assert by_destination["approved-adapter"]["delivered"] == 4
    assert by_destination["approved-adapter"]["failed"] == 1
    assert by_destination["approved-adapter"]["success_rate"] == 0.8
    assert by_destination["approved-adapter"]["retried_jobs"] == 2
    assert by_destination["core"]["pending"] == 1

    alert_codes = {alert["code"] for alert in data["alerts"]}
    assert alert_codes == {
        "pending_queue_age",
        "delivery_jobs_failed",
        "delivery_success_rate_low",
        "delivery_worker_unavailable",
    }


def test_operations_metrics_remains_admin_protected(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    response = client.get("/api/iilp/v1/operations/metrics")
    assert response.status_code == 401


def test_alert_lifecycle_notifications_are_deduplicated_and_resolve(tmp_path, monkeypatch):
    monkeypatch.setenv("IILP_ALERT_WEBHOOK_URL", "https://alerts.example.net/iilp")
    monkeypatch.setenv("IILP_ALERT_ALLOWED_WEBHOOK_HOSTS", "alerts.example.net")
    client = setup_client(tmp_path, monkeypatch)
    import alert_dispatcher

    sent = []
    monkeypatch.setattr(
        alert_dispatcher, "send_notification",
        lambda channel, payload, event_key: sent.append((channel, payload, event_key)),
    )
    active = [{
        "code": "pending_queue_age",
        "severity": "warning",
        "message": "Pending delivery exceeded threshold.",
    }]
    first = alert_dispatcher.synchronize_alerts(active)
    assert first == {"fired": 1, "resolved": 0, "notifications_queued": 1}
    repeated = alert_dispatcher.synchronize_alerts(active)
    assert repeated == {"fired": 0, "resolved": 0, "notifications_queued": 0}

    assert alert_dispatcher.process_one() is True
    assert len(sent) == 1
    assert sent[0][0] == "webhook"
    assert sent[0][1]["event"] == "firing"

    resolved = alert_dispatcher.synchronize_alerts([])
    assert resolved == {"fired": 0, "resolved": 1, "notifications_queued": 1}
    assert alert_dispatcher.synchronize_alerts([]) == {
        "fired": 0, "resolved": 0, "notifications_queued": 0
    }
    assert alert_dispatcher.process_one() is True
    assert len(sent) == 2
    assert sent[1][1]["event"] == "resolved"
    assert sent[0][2] != sent[1][2]

    with gateway.connect_db() as conn:
        state = conn.execute(
            "SELECT active, transition_version FROM operations_alert_states WHERE alert_code=?",
            ("pending_queue_age",),
        ).fetchone()
        jobs = conn.execute(
            "SELECT event_type, status FROM alert_notification_jobs ORDER BY id"
        ).fetchall()
    assert state["active"] == 0
    assert state["transition_version"] == 2
    assert [(row["event_type"], row["status"]) for row in jobs] == [
        ("firing", "delivered"), ("resolved", "delivered")
    ]


def test_alert_notification_failure_is_retried_with_safe_error(tmp_path, monkeypatch):
    monkeypatch.setenv("IILP_ALERT_WEBHOOK_URL", "https://alerts.example.net/iilp")
    monkeypatch.setenv("IILP_ALERT_ALLOWED_WEBHOOK_HOSTS", "alerts.example.net")
    setup_client(tmp_path, monkeypatch)
    import alert_dispatcher

    monkeypatch.setattr(
        alert_dispatcher, "send_notification",
        lambda *args: (_ for _ in ()).throw(RuntimeError("secret response body must not persist")),
    )
    alert_dispatcher.synchronize_alerts([{
        "code": "delivery_jobs_failed",
        "severity": "critical",
        "message": "Delivery failures require operator review.",
    }])
    assert alert_dispatcher.process_one() is True
    with gateway.connect_db() as conn:
        row = conn.execute(
            "SELECT status, attempt_count, last_error FROM alert_notification_jobs"
        ).fetchone()
    assert row["status"] == "pending"
    assert row["attempt_count"] == 1
    assert row["last_error"] == "Notification channel delivery failed"
    assert "secret response body" not in row["last_error"]


def test_alert_webhook_requires_allowlisted_https_and_uses_idempotency_key(tmp_path, monkeypatch):
    setup_client(tmp_path, monkeypatch)
    import alert_dispatcher

    monkeypatch.setenv("IILP_ALERT_WEBHOOK_URL", "https://notify.example.org/hooks/iilp")
    monkeypatch.setenv("IILP_ALERT_ALLOWED_WEBHOOK_HOSTS", "notify.example.org")
    monkeypatch.setenv("IILP_ALERT_WEBHOOK_BEARER_TOKEN", "webhook-secret")
    captured = {}
    def fake_post(url, body, headers, timeout):
        captured.update({"url": url, "body": json.loads(body), "headers": headers, "timeout": timeout})
        return 202, b""
    monkeypatch.setattr(alert_dispatcher, "_post_https", fake_post)

    payload = {
        "event": "firing", "alert_code": "delivery_jobs_failed",
        "severity": "critical", "message": "Failed jobs require review.",
        "transition_version": 1, "occurred_at": datetime.now(timezone.utc).isoformat(),
    }
    alert_dispatcher._send_webhook(payload, "stable-event-key")
    assert captured["url"] == "https://notify.example.org/hooks/iilp"
    assert captured["headers"]["Idempotency-Key"] == "stable-event-key"
    assert captured["headers"]["Authorization"] == "Bearer webhook-secret"
    assert captured["body"] == payload

    monkeypatch.setenv("IILP_ALERT_ALLOWED_WEBHOOK_HOSTS", "other.example.org")
    with pytest.raises(ValueError, match="allowlisted"):
        alert_dispatcher._send_webhook(payload, "stable-event-key")


def test_admin_can_retry_only_failed_alert_notifications(tmp_path, monkeypatch):
    monkeypatch.setenv("IILP_ALERT_WEBHOOK_URL", "https://alerts.example.net/iilp")
    monkeypatch.setenv("IILP_ALERT_ALLOWED_WEBHOOK_HOSTS", "alerts.example.net")
    client = setup_client(tmp_path, monkeypatch)
    import alert_dispatcher

    alert_dispatcher.synchronize_alerts([{
        "code": "worker_unavailable_test",
        "severity": "critical",
        "message": "Worker unavailable test alert.",
    }])
    with gateway.connect_db() as conn:
        conn.execute(
            "UPDATE alert_notification_jobs SET status='failed', attempt_count=8"
        )
        job_id = conn.execute(
            "SELECT id FROM alert_notification_jobs"
        ).fetchone()["id"]

    headers = {"Authorization": "Bearer " + "A" * 48}
    retried = client.post(
        f"/api/iilp/v1/operations/alert-notifications/{job_id}/retry",
        headers=headers,
    )
    assert retried.status_code == 200
    assert retried.json() == {"job_id": job_id, "status": "pending"}
    again = client.post(
        f"/api/iilp/v1/operations/alert-notifications/{job_id}/retry",
        headers=headers,
    )
    assert again.status_code == 404
    with gateway.connect_db() as conn:
        row = conn.execute(
            "SELECT status, attempt_count, last_error FROM alert_notification_jobs WHERE id=?",
            (job_id,),
        ).fetchone()
    assert (row["status"], row["attempt_count"], row["last_error"]) == ("pending", 0, None)


def test_iilp_name_registry_admin_resolve_and_revoke(tmp_path, monkeypatch):
    monkeypatch.setenv("IILP_BROWSER_RESOLUTION_ENABLED", "true")
    client = setup_client(tmp_path, monkeypatch)
    monkeypatch.setattr(gateway, "validate_iilp_destination", lambda value: value)
    admin = {"Authorization": "Bearer " + "A" * 48}
    created = client.post(
        "/api/iilp/v1/names", headers=admin,
        json={"name": "Portal-01", "destination_url": "https://portal.example.org/app"},
    )
    assert created.status_code == 201, created.text
    assert created.json()["name"] == "portal-01"
    assert "destination_url" not in created.json()

    resolved = client.get("/api/iilp/v1/resolve/PORTAL-01")
    assert resolved.status_code == 200
    assert resolved.json()["destination"] == "https://portal.example.org/app"
    assert resolved.json()["canonical"] == "portal-01"

    unauthenticated = client.post(
        "/api/iilp/v1/names", json={
            "name": "other", "destination_url": "https://other.example.org"
        }
    )
    assert unauthenticated.status_code == 401

    revoked = client.post("/api/iilp/v1/names/portal-01/revoke", headers=admin)
    assert revoked.status_code == 200
    assert client.get("/api/iilp/v1/resolve/portal-01").status_code == 404


def test_iilp_name_registry_expired_and_disabled(tmp_path, monkeypatch):
    from datetime import timedelta
    monkeypatch.setenv("IILP_BROWSER_RESOLUTION_ENABLED", "true")
    client = setup_client(tmp_path, monkeypatch)
    monkeypatch.setattr(gateway, "validate_iilp_destination", lambda value: value)
    admin = {"Authorization": "Bearer " + "A" * 48}
    expired = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    created = client.post(
        "/api/iilp/v1/names", headers=admin,
        json={"name": "expired-name", "destination_url": "https://expired.example.org",
              "expires_at": expired},
    )
    assert created.status_code == 422
    monkeypatch.setenv("IILP_BROWSER_RESOLUTION_ENABLED", "false")
    assert client.get("/api/iilp/v1/resolve/expired-name").status_code == 503


def test_iilp_destination_policy_rejects_unsafe_urls(tmp_path, monkeypatch):
    setup_client(tmp_path, monkeypatch)
    for value in (
        "http://portal.example.org",
        "https://user:pass@portal.example.org",
        "https://portal.example.org:8443",
        "https://127.0.0.1",
        "https://portal.example.org/#fragment",
    ):
        with pytest.raises(ValueError):
            gateway.validate_iilp_destination(value)
