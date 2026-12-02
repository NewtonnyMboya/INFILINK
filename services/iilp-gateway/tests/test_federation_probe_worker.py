from datetime import datetime, timezone

import app as gateway
import database
import federation_probe_worker as worker


def test_probe_worker_persists_peer_result_and_fresh_heartbeat(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(database, "IS_POSTGRES", False)
    monkeypatch.setattr(database, "DATABASE_URL", "")
    monkeypatch.setattr(gateway, "DB_PATH", str(tmp_path / "probe-worker.sqlite3"))
    monkeypatch.setattr(worker, "WORKER_ID", "test-federation-probe-worker")
    gateway.init_db()

    now = datetime.now(timezone.utc).isoformat()
    with gateway.connect_db() as conn:
        conn.execute(
            """INSERT INTO federation_peers
               (gateway_id, display_name, token_hash, status, created_at, updated_at)
               VALUES (?, ?, ?, 'active', ?, ?)""",
            ("peer-test-east", "Test peer", "token-hash", now, now),
        )

    monkeypatch.setattr(
        worker, "probe_peer",
        lambda peer_id: {"status": "healthy", "latency_ms": 12.5},
    )
    results = worker.probe_active_peers_once()
    assert results == [{"gateway_id": "peer-test-east", "status": "healthy", "latency_ms": 12.5}]
    assert '"status":"healthy"' in capsys.readouterr().out

    with gateway.connect_db() as conn:
        peer = conn.execute(
            "SELECT last_probe_at, last_probe_status, last_probe_latency_ms FROM federation_peers WHERE gateway_id=?",
            ("peer-test-east",),
        ).fetchone()
        heartbeat = conn.execute(
            "SELECT status, last_seen_at FROM worker_heartbeats WHERE worker_id=?",
            ("test-federation-probe-worker",),
        ).fetchone()

    assert peer["last_probe_at"] is not None
    assert peer["last_probe_status"] == "healthy"
    assert peer["last_probe_latency_ms"] == 12.5
    assert heartbeat["status"] == "running"
    assert (datetime.now(timezone.utc) - datetime.fromisoformat(heartbeat["last_seen_at"]).astimezone(timezone.utc)).total_seconds() < 10

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]