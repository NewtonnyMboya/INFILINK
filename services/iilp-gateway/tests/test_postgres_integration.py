"""PostgreSQL integration tests for the IILP gateway database.

Set IILP_TEST_POSTGRES_URL to a disposable PostgreSQL database to run these.
The regular SQLite test suite skips this module's tests when it is unset.
"""
from concurrent.futures import ThreadPoolExecutor
import os
import sys
import uuid

import pytest

# Ensure the gateway package root is importable when pytest collects this file
# directly from the tests/ directory in CI and local runs.
GATEWAY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if GATEWAY_ROOT not in sys.path:
    sys.path.insert(0, GATEWAY_ROOT)

import database


POSTGRES_URL = os.getenv("IILP_TEST_POSTGRES_URL", "").strip()


@pytest.fixture
def postgres_db(monkeypatch):
    if not POSTGRES_URL:
        pytest.skip("IILP_TEST_POSTGRES_URL is not configured")
    if database.psycopg is None:
        pytest.skip("psycopg is not installed")
    from psycopg.conninfo import conninfo_to_dict
    database_name = conninfo_to_dict(POSTGRES_URL).get("dbname", "")
    if not database_name.endswith("_test"):
        raise RuntimeError("IILP_TEST_POSTGRES_URL must target a dedicated *_test database")
    monkeypatch.setattr(database, "DATABASE_URL", POSTGRES_URL)
    monkeypatch.setattr(database, "IS_POSTGRES", True)
    import app as gateway
    monkeypatch.setattr(gateway, "DATABASE_IS_POSTGRES", True)
    database.init_db("unused-postgres-path")
    partner_id = "pg-test-" + uuid.uuid4().hex[:24]
    with database.connect_db("unused-postgres-path") as conn:
        conn.execute(
            """INSERT INTO partners
               (partner_id, display_name, token_hash, status, created_at)
               VALUES (?, ?, ?, 'active', ?)""",
            (partner_id, "PostgreSQL integration test", uuid.uuid4().hex, "2026-01-01T00:00:00+00:00"),
        )
    try:
        yield partner_id
    finally:
        with database.connect_db("unused-postgres-path") as conn:
            conn.execute("DELETE FROM audit_events WHERE partner_id = ?", (partner_id,))
            conn.execute("DELETE FROM messages WHERE partner_id = ?", (partner_id,))
            conn.execute("DELETE FROM partners WHERE partner_id = ?", (partner_id,))


def test_postgres_schema_bootstrap_and_usage_upsert(postgres_db):
    with database.connect_db("unused-postgres-path") as conn:
        first = database.increment_usage(conn, postgres_db, "minute", "integration-window")
        second = database.increment_usage(conn, postgres_db, "minute", "integration-window")
        row = conn.execute(
            """SELECT usage_count FROM partner_usage
               WHERE partner_id = ? AND window_kind = ? AND window_start = ?""",
            (postgres_db, "minute", "integration-window"),
        ).fetchone()
    assert (first, second, row["usage_count"]) == (1, 2, 2)


def test_postgres_usage_increment_rolls_back_with_transaction(postgres_db):
    with pytest.raises(RuntimeError, match="force rollback"):
        with database.connect_db("unused-postgres-path") as conn:
            database.increment_usage(conn, postgres_db, "day", "rollback-window")
            raise RuntimeError("force rollback")

    with database.connect_db("unused-postgres-path") as conn:
        row = conn.execute(
            """SELECT usage_count FROM partner_usage
               WHERE partner_id = ? AND window_kind = ? AND window_start = ?""",
            (postgres_db, "day", "rollback-window"),
        ).fetchone()
    assert row is None


def test_postgres_usage_counter_is_atomic_across_connections(postgres_db):
    def increment(_):
        with database.connect_db("unused-postgres-path") as conn:
            return database.increment_usage(conn, postgres_db, "minute", "concurrent-window")

    with ThreadPoolExecutor(max_workers=8) as pool:
        counts = list(pool.map(increment, range(32)))

    assert sorted(counts) == list(range(1, 33))


def test_postgres_gateway_api_registration_signed_submission_and_isolation(postgres_db, monkeypatch):
    """Exercise the real FastAPI routes against PostgreSQL, not only SQL helpers."""
    import hashlib
    import hmac
    import json
    import secrets
    import time
    from datetime import datetime, timezone

    from fastapi.testclient import TestClient
    import app as gateway

    monkeypatch.setattr(gateway, "ADMIN_KEY", "A" * 48)
    monkeypatch.setattr(gateway, "TOKEN_PEPPER", "P" * 48)
    monkeypatch.setattr(gateway, "DB_PATH", "unused-postgres-path")

    with TestClient(gateway.app) as client:
        admin_headers = {"Authorization": "Bearer " + "A" * 48}

        def register(partner_id, display_name, quota=100):
            response = client.post(
                "/api/iilp/v1/partners",
                headers=admin_headers,
                json={
                    "partner_id": partner_id,
                    "display_name": display_name,
                    "rate_limit_per_minute": 50,
                    "daily_quota": quota,
                },
            )
            assert response.status_code == 201, response.text
            token = response.json()["api_token"]
            for destination in ("infilink-core", "test-sink"):
                configured = client.post(
                    f"/api/iilp/v1/partners/{partner_id}/destinations",
                    headers=admin_headers,
                    json={"destination_key": destination, "allowed_message_types": ["*"]},
                )
                assert configured.status_code == 201, configured.text
            return token

        token_a = register("pg-api-a-" + uuid.uuid4().hex[:8], "PostgreSQL Partner A")
        partner_a = client.get("/api/iilp/v1/partners", headers=admin_headers).json()["partners"]
        partner_a_id = next(p["partner_id"] for p in partner_a if p["display_name"] == "PostgreSQL Partner A")
        token_b = register("pg-api-b-" + uuid.uuid4().hex[:8], "PostgreSQL Partner B")

        def submit(token, message_id, nonce=None, destination="infilink-core", message_type="integration.test"):
            body = {
                "messageId": message_id,
                "destination": destination,
                "messageType": message_type,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": {"verified": True},
            }
            raw = json.dumps(body, separators=(",", ":")).encode()
            timestamp = str(int(time.time()))
            nonce = nonce or secrets.token_urlsafe(18)
            canonical = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + raw
            signature = hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()
            return client.post(
                "/api/iilp/v1/partner/messages",
                content=raw,
                headers={
                    "Authorization": "Bearer " + token,
                    "X-IILP-Timestamp": timestamp,
                    "X-IILP-Nonce": nonce,
                    "X-IILP-Signature": signature,
                },
            ), nonce, body

        message_id = "pg-api-message-" + uuid.uuid4().hex[:12]
        accepted, replay_nonce, _ = submit(token_a, message_id)
        assert accepted.status_code == 201, accepted.text

        policy_update = client.post(
            f"/api/iilp/v1/partners/{partner_a_id}/destinations",
            headers=admin_headers,
            json={"destination_key": "test-sink", "allowed_message_types": ["invoice.created"]},
        )
        assert policy_update.status_code == 201, policy_update.text
        denied_destination, _, _ = submit(
            token_a, "pg-api-denied-destination-" + uuid.uuid4().hex[:8],
            destination="unconfigured-sink",
        )
        assert denied_destination.status_code == 403
        denied_type, _, _ = submit(
            token_a, "pg-api-denied-type-" + uuid.uuid4().hex[:8],
            destination="test-sink", message_type="invoice.cancelled",
        )
        assert denied_type.status_code == 403

        replay, _, _ = submit(token_a, "pg-api-replay-" + uuid.uuid4().hex[:8], replay_nonce)
        assert replay.status_code == 409

        duplicate, _, _ = submit(token_a, message_id)
        assert duplicate.status_code == 409

        own = client.get(
            "/api/iilp/v1/partner/messages",
            headers={"Authorization": "Bearer " + token_a},
        )
        other = client.get(
            "/api/iilp/v1/partner/messages",
            headers={"Authorization": "Bearer " + token_b},
        )
        assert any(item["messageId"] == message_id for item in own.json()["messages"])
        assert other.json()["messages"] == []

        jobs = client.get("/api/iilp/v1/delivery-jobs", headers=admin_headers)
        assert any(job["message_id"] == message_id and job["status"] == "pending"
                   for job in jobs.json()["jobs"])
        audit = client.get(
            "/api/iilp/v1/audit",
            params={"partner_id": partner_a_id},
            headers=admin_headers,
        )
        assert any(event["event_type"] == "message.accepted" for event in audit.json()["events"])

        revoked = client.post(
            f"/api/iilp/v1/partners/{partner_a_id}/revoke",
            headers=admin_headers,
        )
        assert revoked.status_code == 200
        denied = client.get(
            "/api/iilp/v1/partner/messages",
            headers={"Authorization": "Bearer " + token_a},
        )
        assert denied.status_code == 401


def test_postgres_gateway_api_enforces_partner_daily_quota(postgres_db, monkeypatch):
    import hashlib
    import hmac
    import json
    import secrets
    import time
    from datetime import datetime, timezone

    from fastapi.testclient import TestClient
    import app as gateway

    monkeypatch.setattr(gateway, "ADMIN_KEY", "A" * 48)
    monkeypatch.setattr(gateway, "TOKEN_PEPPER", "P" * 48)
    monkeypatch.setattr(gateway, "DB_PATH", "unused-postgres-path")

    with TestClient(gateway.app) as client:
        registered = client.post(
            "/api/iilp/v1/partners",
            headers={"Authorization": "Bearer " + "A" * 48},
            json={
                "partner_id": "pg-quota-" + uuid.uuid4().hex[:12],
                "display_name": "PostgreSQL Quota Partner",
                "rate_limit_per_minute": 50,
                "daily_quota": 1,
            },
        )
        assert registered.status_code == 201, registered.text
        token = registered.json()["api_token"]
        configured = client.post(
            f"/api/iilp/v1/partners/{registered.json()['partner_id']}/destinations",
            headers={"Authorization": "Bearer " + "A" * 48},
            json={"destination_key": "infilink-core", "allowed_message_types": ["*"]},
        )
        assert configured.status_code == 201, configured.text

        def submit(message_id):
            body = {
                "messageId": message_id,
                "destination": "infilink-core",
                "messageType": "quota.test",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "payload": {},
            }
            raw = json.dumps(body, separators=(",", ":")).encode()
            timestamp = str(int(time.time()))
            nonce = secrets.token_urlsafe(18)
            canonical = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + raw
            signature = hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()
            return client.post(
                "/api/iilp/v1/partner/messages",
                content=raw,
                headers={
                    "Authorization": "Bearer " + token,
                    "X-IILP-Timestamp": timestamp,
                    "X-IILP-Nonce": nonce,
                    "X-IILP-Signature": signature,
                },
            )

        fixed_now = datetime.now(timezone.utc)
        monkeypatch.setattr(gateway, "utc_now", lambda: fixed_now)
        with ThreadPoolExecutor(max_workers=12) as pool:
            responses = list(pool.map(
                lambda index: submit(f"pg-quota-race-{index:04d}"),
                range(12),
            ))
        statuses = [response.status_code for response in responses]
        assert statuses.count(201) == 1, [response.text for response in responses]
        assert statuses.count(429) == 11
        assert all(
            "daily message quota" in response.json()["detail"].lower()
            for response in responses if response.status_code == 429
        )


def test_postgres_outbox_claims_are_unique_across_workers(postgres_db, monkeypatch):
    """FOR UPDATE SKIP LOCKED must prevent workers claiming the same job."""
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timezone
    import delivery_worker

    monkeypatch.setattr(delivery_worker, "IS_POSTGRES", True)
    now = datetime.now(timezone.utc).isoformat()
    expected = 24
    with database.connect_db("unused-postgres-path") as conn:
        for index in range(expected):
            message_id = f"pg-claim-{uuid.uuid4().hex[:16]}"
            conn.execute(
                """INSERT INTO messages
                   (partner_id, message_id, destination, message_type, timestamp, payload_json, received_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (postgres_db, message_id, "test-sink", "claim.test", now, "{}", now),
            )
            conn.execute(
                """INSERT INTO delivery_jobs
                   (partner_id, message_id, status, attempt_count, available_at, created_at, updated_at)
                   VALUES (?, ?, 'pending', 0, ?, ?, ?)""",
                (postgres_db, message_id, now, now, now),
            )

    with ThreadPoolExecutor(max_workers=8) as pool:
        claims = list(pool.map(lambda _: delivery_worker.claim_one(), range(expected)))

    claimed_ids = [job["job_id"] for job in claims if job is not None]
    assert len(claimed_ids) == expected
    assert len(set(claimed_ids)) == expected



def test_postgres_schema_migration_baseline_is_recorded_once(postgres_db):
    with database.connect_db("unused-postgres-path") as conn:
        rows = conn.execute(
            "SELECT version, name FROM schema_migrations ORDER BY version"
        ).fetchall()
    assert any(
        row["version"] == 1 and row["name"] == "baseline_existing_schema"
        for row in rows
    )
    assert any(
        row["version"] == 2 and row["name"] == "delivery_job_explicit_lease"
        for row in rows
    )
    assert any(
        row["version"] == 3 and row["name"] == "delivery_job_claim_fencing"
        for row in rows
    )
    assert any(
        row["version"] == 4 and row["name"] == "worker_heartbeat_registry"
        for row in rows
    )
    assert any(
        row["version"] == 5 and row["name"] == "partner_destination_authorization"
        for row in rows
    )
    assert any(
        row["version"] == 7 and row["name"] == "governed_iilp_service_registry"
        for row in rows
    )
    with database.connect_db("unused-postgres-path") as conn:
        columns = {row["column_name"] for row in conn.execute(
            """SELECT column_name FROM information_schema.columns
               WHERE table_schema = current_schema() AND table_name = 'delivery_jobs'"""
        ).fetchall()}
    assert "lease_expires_at" in columns
    assert "lease_token" in columns
    with database.connect_db("unused-postgres-path") as conn:
        heartbeat_table = conn.execute("SELECT to_regclass('worker_heartbeats') AS name").fetchone()
    assert heartbeat_table["name"] == "worker_heartbeats"
    with database.connect_db("unused-postgres-path") as conn:
        policy_table = conn.execute("SELECT to_regclass('partner_destinations') AS name").fetchone()
    assert policy_table["name"] == "partner_destinations"
    with database.connect_db("unused-postgres-path") as conn:
        alert_table = conn.execute("SELECT to_regclass('alert_notification_jobs') AS name").fetchone()
        alert_state_table = conn.execute("SELECT to_regclass('operations_alert_states') AS name").fetchone()
    assert alert_table["name"] == "alert_notification_jobs"
    assert alert_state_table["name"] == "operations_alert_states"
    with database.connect_db("unused-postgres-path") as conn:
        service_table = conn.execute("SELECT to_regclass('iilp_services') AS name").fetchone()
    assert service_table["name"] == "iilp_services"
    with database.connect_db("unused-postgres-path") as conn:
        peer_table = conn.execute("SELECT to_regclass('federation_peers') AS name").fetchone()
        nonce_table = conn.execute("SELECT to_regclass('federation_nonces') AS name").fetchone()
    assert peer_table["name"] == "federation_peers"
    assert nonce_table["name"] == "federation_nonces"
    with database.connect_db("unused-postgres-path") as conn:
        inbox_table = conn.execute("SELECT to_regclass('federation_inbox') AS name").fetchone()
    assert inbox_table["name"] == "federation_inbox"
    with database.connect_db("unused-postgres-path") as conn:
        routes_table = conn.execute("SELECT to_regclass('iilp_service_routes') AS name").fetchone()
    assert routes_table["name"] == "iilp_service_routes"


def test_postgres_migration_failure_rolls_back_ddl(postgres_db):
    def broken_upgrade(conn):
        conn.execute("CREATE TABLE migration_partial_probe (id BIGINT PRIMARY KEY)")
        raise RuntimeError("simulated migration failure")

    with pytest.raises(RuntimeError, match="simulated migration failure"):
        with database.connect_db("unused-postgres-path") as conn:
            database.apply_migrations(
                conn, ((14, "simulated_failure", broken_upgrade),)
            )

    with database.connect_db("unused-postgres-path") as conn:
        table = conn.execute(
            "SELECT to_regclass('migration_partial_probe') AS name"
        ).fetchone()
        versions = [row["version"] for row in conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version"
        ).fetchall()]
    assert table["name"] is None
    assert versions == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]



def test_postgres_alert_transition_outbox_is_deduplicated(postgres_db, monkeypatch):
    import alert_dispatcher

    monkeypatch.setenv("IILP_ALERT_WEBHOOK_URL", "https://alerts.example.net/iilp")
    monkeypatch.setenv("IILP_ALERT_ALLOWED_WEBHOOK_HOSTS", "alerts.example.net")
    code = "pg-alert-" + uuid.uuid4().hex[:16]
    alert = {
        "code": code,
        "severity": "warning",
        "message": "PostgreSQL alert integration probe.",
    }
    with database.connect_db("unused-postgres-path") as conn:
        existing = [
            {"code": row["alert_code"], "severity": row["severity"], "message": row["message"]}
            for row in conn.execute(
                """SELECT alert_code, severity, message FROM operations_alert_states
                   WHERE active=1"""
            ).fetchall()
        ]
    first = alert_dispatcher.synchronize_alerts(existing + [alert])
    repeated = alert_dispatcher.synchronize_alerts(existing + [alert])
    assert first == {"fired": 1, "resolved": 0, "notifications_queued": 1}
    assert repeated == {"fired": 0, "resolved": 0, "notifications_queued": 0}

    resolved = alert_dispatcher.synchronize_alerts(existing)
    assert resolved == {"fired": 0, "resolved": 1, "notifications_queued": 1}
    with database.connect_db("unused-postgres-path") as conn:
        jobs = conn.execute(
            """SELECT event_type, status, channel FROM alert_notification_jobs
               WHERE alert_code=? ORDER BY transition_version""",
            (code,),
        ).fetchall()
        state = conn.execute(
            "SELECT active, transition_version FROM operations_alert_states WHERE alert_code=?",
            (code,),
        ).fetchone()
    assert [(row["event_type"], row["status"], row["channel"]) for row in jobs] == [
        ("firing", "pending", "webhook"),
        ("resolved", "pending", "webhook"),
    ]
    assert (state["active"], state["transition_version"]) == (0, 2)


def test_postgres_alert_notification_claims_are_unique_across_workers(postgres_db, monkeypatch):
    import alert_dispatcher

    monkeypatch.setenv("IILP_ALERT_WEBHOOK_URL", "https://alerts.example.net/iilp")
    monkeypatch.setenv("IILP_ALERT_ALLOWED_WEBHOOK_HOSTS", "alerts.example.net")
    with database.connect_db("unused-postgres-path") as conn:
        existing = [
            {"code": row["alert_code"], "severity": row["severity"], "message": row["message"]}
            for row in conn.execute(
                """SELECT alert_code, severity, message FROM operations_alert_states
                   WHERE active=1"""
            ).fetchall()
        ]
    batch = [{
        "code": "pg-alert-claim-" + uuid.uuid4().hex[:16],
        "severity": "warning",
        "message": "Concurrent alert claim integration probe.",
    } for _ in range(20)]
    result = alert_dispatcher.synchronize_alerts(existing + batch)
    assert result["fired"] == 20
    with ThreadPoolExecutor(max_workers=10) as pool:
        claims = list(pool.map(lambda _: alert_dispatcher.claim_one(), range(20)))
    claimed = [job for job in claims if job is not None]
    claimed_ids = [job["job_id"] for job in claimed]
    assert len(claimed_ids) == 20
    assert len(set(claimed_ids)) == 20
    for job in claimed:
        assert alert_dispatcher._finish(job) is True



def test_postgres_alert_dispatcher_retries_and_redacts_failures(postgres_db, monkeypatch):
    import uuid
    from datetime import datetime, timedelta, timezone
    import alert_dispatcher

    monkeypatch.setattr(alert_dispatcher, "MAX_ATTEMPTS", 2)
    monkeypatch.setenv("IILP_ALERT_WEBHOOK_URL", "https://alerts.example.test/hook")
    monkeypatch.setenv("IILP_ALERT_ALLOWED_WEBHOOK_HOSTS", "alerts.example.test")
    alert_code = "pg_alert_" + uuid.uuid4().hex[:10]
    # This test owns the alert outbox state in the disposable integration DB.
    # Clear earlier tests' jobs so process_one() deterministically claims this job.
    with database.connect_db("unused-postgres-path") as conn:
        conn.execute("DELETE FROM alert_notification_jobs")
        conn.execute("DELETE FROM operations_alert_states")
    result = alert_dispatcher.synchronize_alerts([{
        "code": alert_code,
        "severity": "critical",
        "message": "PostgreSQL alert dispatcher retry test",
    }])
    assert result == {"fired": 1, "resolved": 0, "notifications_queued": 1}

    def fail_delivery(channel, payload, event_key):
        raise RuntimeError("simulated provider secret must not be stored")

    monkeypatch.setattr(alert_dispatcher, "send_notification", fail_delivery)
    assert alert_dispatcher.process_one()
    with database.connect_db("unused-postgres-path") as conn:
        first = conn.execute(
            "SELECT status, attempt_count, last_error FROM alert_notification_jobs WHERE alert_code=?",
            (alert_code,),
        ).fetchone()
        conn.execute(
            "UPDATE alert_notification_jobs SET available_at=? WHERE alert_code=?",
            ((datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(), alert_code),
        )
    assert first["status"] == "pending"
    assert first["attempt_count"] == 1
    assert "simulated provider secret" not in first["last_error"]

    assert alert_dispatcher.process_one()
    with database.connect_db("unused-postgres-path") as conn:
        final = conn.execute(
            "SELECT status, attempt_count, last_error FROM alert_notification_jobs WHERE alert_code=?",
            (alert_code,),
        ).fetchone()
    assert final["status"] == "failed"
    assert final["attempt_count"] == 2
    assert final["last_error"] == "Notification delivery retry budget exhausted"



def test_postgres_gateway_api_enforces_partner_rate_limit_concurrently(postgres_db, monkeypatch):
    import hashlib
    import hmac
    import json
    import secrets
    import time
    from datetime import datetime, timezone
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timezone

    from fastapi.testclient import TestClient
    import app as gateway

    monkeypatch.setattr(gateway, "ADMIN_KEY", "A" * 48)
    monkeypatch.setattr(gateway, "TOKEN_PEPPER", "P" * 48)
    monkeypatch.setattr(gateway, "DB_PATH", "unused-postgres-path")
    fixed_now = datetime.now(timezone.utc)
    monkeypatch.setattr(gateway, "utc_now", lambda: fixed_now)

    with TestClient(gateway.app) as client:
        partner_id = "pg-rate-race-" + uuid.uuid4().hex[:12]
        registered = client.post(
            "/api/iilp/v1/partners",
            headers={"Authorization": "Bearer " + "A" * 48},
            json={
                "partner_id": partner_id,
                "display_name": "PostgreSQL Rate Race",
                "rate_limit_per_minute": 1,
                "daily_quota": 100,
            },
        )
        assert registered.status_code == 201, registered.text
        token = registered.json()["api_token"]
        configured = client.post(
            f"/api/iilp/v1/partners/{partner_id}/destinations",
            headers={"Authorization": "Bearer " + "A" * 48},
            json={"destination_key": "infilink-core", "allowed_message_types": ["*"]},
        )
        assert configured.status_code == 201, configured.text

        def submit(index):
            body = {
                "messageId": f"pg-rate-race-{index:04d}",
                "destination": "infilink-core",
                "messageType": "rate.test",
                "timestamp": fixed_now.isoformat(),
                "payload": {},
            }
            raw = json.dumps(body, separators=(",", ":")).encode()
            timestamp = str(int(time.time()))
            nonce = secrets.token_urlsafe(18)
            canonical = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + raw
            signature = hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()
            return client.post(
                "/api/iilp/v1/partner/messages",
                content=raw,
                headers={
                    "Authorization": "Bearer " + token,
                    "X-IILP-Timestamp": timestamp,
                    "X-IILP-Nonce": nonce,
                    "X-IILP-Signature": signature,
                },
            )

        with ThreadPoolExecutor(max_workers=12) as pool:
            responses = list(pool.map(submit, range(12)))
        statuses = [response.status_code for response in responses]
        assert statuses.count(201) == 1, [response.text for response in responses]
        assert statuses.count(429) == 11
        assert all(
            "rate limit" in response.json()["detail"].lower()
            for response in responses if response.status_code == 429
        )


def test_postgres_outbox_fences_expired_worker_acknowledgements(postgres_db, monkeypatch):
    from datetime import datetime, timedelta, timezone
    import delivery_worker

    monkeypatch.setattr(delivery_worker, "IS_POSTGRES", True)
    now = datetime.now(timezone.utc).isoformat()
    message_id = "pg-fence-" + uuid.uuid4().hex[:16]
    with database.connect_db("unused-postgres-path") as conn:
        conn.execute(
            """INSERT INTO messages
               (partner_id, message_id, destination, message_type, timestamp, payload_json, received_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (postgres_db, message_id, "test-sink", "fence.test", now, "{}", now),
        )
        conn.execute(
            """INSERT INTO delivery_jobs
               (partner_id, message_id, status, attempt_count, available_at, created_at, updated_at)
               VALUES (?, ?, 'pending', 0, ?, ?, ?)""",
            (postgres_db, message_id, now, now, now),
        )

    first = delivery_worker.claim_one()
    assert first and first["lease_token"]
    assert delivery_worker.renew_lease(first["job_id"], first["lease_token"])

    with database.connect_db("unused-postgres-path") as conn:
        conn.execute(
            "UPDATE delivery_jobs SET lease_expires_at=? WHERE id=?",
            ((datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(), first["job_id"]),
        )
    second = delivery_worker.claim_one()
    assert second and second["lease_token"] != first["lease_token"]
    assert not delivery_worker.renew_lease(first["job_id"], first["lease_token"])
    assert not delivery_worker._mark_delivered(first)

    with database.connect_db("unused-postgres-path") as conn:
        row = conn.execute(
            "SELECT status, lease_token, attempt_count FROM delivery_jobs WHERE id=?",
            (first["job_id"],),
        ).fetchone()
    assert row["status"] == "processing"
    assert row["lease_token"] == second["lease_token"]
    assert row["attempt_count"] == 2


def test_postgres_migration_runner_rejects_version_gaps(postgres_db):
    # The expected failure exits the connection context exceptionally, rolling
    # back the deliberate gap so this shared disposable database stays usable.
    with pytest.raises(RuntimeError, match="Missing migration 3"):
        with database.connect_db("unused-postgres-path") as conn:
            conn.execute("DELETE FROM schema_migrations WHERE version = 3")
            database.apply_migrations(conn)
