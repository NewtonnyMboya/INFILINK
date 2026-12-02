"""Periodic outbound mTLS and signed-handshake checks for active IILP peers."""
from __future__ import annotations

import json
import os
import signal
import socket
import sys
import threading
from datetime import datetime, timezone

import app as gateway
from federation_adapter import probe_peer

WORKER_ID = os.getenv("IILP_FEDERATION_PROBE_WORKER_ID", "iilp-federation-probe-1")


def stamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def record_heartbeat(state: str) -> None:
    now = stamp()
    with gateway.connect_db() as conn:
        conn.execute(
            """INSERT INTO worker_heartbeats(worker_id, hostname, status, started_at, last_seen_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(worker_id) DO UPDATE SET hostname=excluded.hostname,
                 status=excluded.status, last_seen_at=excluded.last_seen_at""",
            (WORKER_ID, socket.gethostname(), state, now, now),
        )


def probe_active_peers_once() -> list[dict]:
    with gateway.connect_db() as conn:
        peers = [row["gateway_id"] for row in conn.execute(
            "SELECT gateway_id FROM federation_peers WHERE status='active' ORDER BY gateway_id"
        ).fetchall()]
    results = []
    for peer_id in peers:
        # Refresh liveness around each bounded network probe so a large peer set
        # cannot make a healthy worker appear stale between loop iterations.
        record_heartbeat("running")
        try:
            result = probe_peer(peer_id)
        except Exception:
            result = {"status": "worker_error", "latency_ms": None}
        state = result.get("status", "worker_error")
        if state not in {"healthy", "unhealthy", "authentication_failed", "configuration_error", "timeout", "tls_error", "unreachable", "worker_error"}:
            state = "worker_error"
        latency = result.get("latency_ms")
        if not isinstance(latency, (int, float)) or latency < 0:
            latency = None
        with gateway.connect_db() as conn:
            conn.execute(
                """UPDATE federation_peers SET last_probe_at=?, last_probe_status=?,
                   last_probe_latency_ms=? WHERE gateway_id=? AND status='active'""",
                (stamp(), state, latency, peer_id),
            )
        item = {"gateway_id": peer_id, "status": state, "latency_ms": latency}
        results.append(item)
        print(json.dumps(item, separators=(",", ":")), flush=True)
        record_heartbeat("running")
    return results


def main() -> None:
    interval = int(os.getenv("IILP_FEDERATION_PROBE_INTERVAL_SECONDS", "60"))
    if not 15 <= interval <= 3600:
        raise ValueError("IILP_FEDERATION_PROBE_INTERVAL_SECONDS must be 15..3600")
    stopping = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    signal.signal(signal.SIGINT, lambda *_: stopping.set())
    record_heartbeat("running")
    try:
        if "--once" in sys.argv[1:]:
            probe_active_peers_once()
            return
        while not stopping.is_set():
            record_heartbeat("running")
            probe_active_peers_once()
            stopping.wait(interval)
    finally:
        record_heartbeat("stopped")


if __name__ == "__main__":
    main()

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]