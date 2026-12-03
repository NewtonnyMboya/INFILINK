"""IILP transactional outbox worker.

The worker is transport-agnostic. Configure an HTTPS delivery adapter before
running it; no messages are silently marked delivered without a successful
adapter response.
"""
from __future__ import annotations

import json
import os
import signal
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable

import app as gateway
import database

# Compatibility mirror for tests and diagnostics; runtime decisions read database.IS_POSTGRES.
IS_POSTGRES = database.IS_POSTGRES

MAX_ATTEMPTS = int(os.getenv("IILP_DELIVERY_MAX_ATTEMPTS", "8"))
LEASE_SECONDS = max(3, int(os.getenv("IILP_DELIVERY_LEASE_SECONDS", "300")))
HEARTBEAT_SECONDS = max(1, LEASE_SECONDS / 3)
WORKER_ID = os.getenv("IILP_WORKER_ID", uuid.uuid4().hex)
WORKER_STARTED_AT = datetime.now(timezone.utc)


def now():
    return datetime.now(timezone.utc)


def stamp(value):
    return value.isoformat()


def claim_one():
    """Atomically lease one ready job with a unique fencing token."""
    current = now()
    lease_expiry = stamp(current + timedelta(seconds=LEASE_SECONDS))
    lease_token = uuid.uuid4().hex
    with gateway.connect_db() as conn:
        if not database.IS_POSTGRES:
            conn.execute("BEGIN IMMEDIATE")
        query = """SELECT id, partner_id, message_id, attempt_count
                   FROM delivery_jobs
                   WHERE (status='pending' AND available_at<=?)
                      OR (status='processing' AND lease_expires_at<=?)
                   ORDER BY id LIMIT 1"""
        if database.IS_POSTGRES:
            query += " FOR UPDATE SKIP LOCKED"
        row = conn.execute(query, (stamp(current), stamp(current))).fetchone()
        if row is None:
            return None
        attempt = row["attempt_count"] + 1
        conn.execute(
            """UPDATE delivery_jobs
               SET status='processing', attempt_count=?, updated_at=?,
                   lease_expires_at=?, lease_token=?
               WHERE id=?""",
            (attempt, stamp(current), lease_expiry, lease_token, row["id"]),
        )
        message = conn.execute(
            """SELECT destination, message_type, timestamp, payload_json
               FROM messages WHERE partner_id=? AND message_id=?""",
            (row["partner_id"], row["message_id"]),
        ).fetchone()
    if message is None:
        raise RuntimeError("Outbox job references a missing message")
    return {
        "job_id": row["id"], "partner_id": row["partner_id"],
        "message_id": row["message_id"], "attempt": attempt,
        "lease_token": lease_token, "destination": message["destination"],
        "message_type": message["message_type"], "timestamp": message["timestamp"],
        "payload": json.loads(message["payload_json"]),
    }


def renew_lease(job_id: int, lease_token: str) -> bool:
    """Extend a lease only while this worker still owns its claim."""
    current = now()
    with gateway.connect_db() as conn:
        cursor = conn.execute(
            """UPDATE delivery_jobs SET lease_expires_at=?, updated_at=?
               WHERE id=? AND status='processing' AND lease_token=? AND lease_expires_at>?""",
            (stamp(current + timedelta(seconds=LEASE_SECONDS)), stamp(current),
             job_id, lease_token, stamp(current)),
        )
        return cursor.rowcount == 1


def _mark_delivered(job: dict) -> bool:
    current = stamp(now())
    with gateway.connect_db() as conn:
        cursor = conn.execute(
            """UPDATE delivery_jobs
               SET status='delivered', last_error=NULL, updated_at=?,
                   lease_expires_at=NULL, lease_token=NULL
               WHERE id=? AND status='processing' AND lease_token=? AND lease_expires_at>?""",
            (current, job["job_id"], job["lease_token"], current),
        )
    if cursor.rowcount != 1:
        return False
    gateway.audit_event(job["partner_id"], "delivery.attempt", "delivered",
                        "Downstream adapter acknowledged delivery")
    return True


def _mark_failure(job: dict, exc: Exception) -> bool:
    current = stamp(now())
    error = f"{type(exc).__name__}: delivery adapter failed"[:240]
    if job["attempt"] >= MAX_ATTEMPTS:
        state, available = "failed", current
    else:
        state = "pending"
        delay = min(3600, 5 * (2 ** (job["attempt"] - 1)))
        available = stamp(now() + timedelta(seconds=delay))
    with gateway.connect_db() as conn:
        cursor = conn.execute(
            """UPDATE delivery_jobs
               SET status=?, available_at=?, last_error=?, updated_at=?,
                   lease_expires_at=NULL, lease_token=NULL
               WHERE id=? AND status='processing' AND lease_token=? AND lease_expires_at>?""",
            (state, available, error, current, job["job_id"], job["lease_token"], current),
        )
    if cursor.rowcount != 1:
        return False
    gateway.audit_event(job["partner_id"], "delivery.attempt", state, error)
    return True


def process_one(sender: Callable[[dict], None]) -> bool:
    """Deliver one job, renewing its lease and fencing stale acknowledgements."""
    job = claim_one()
    if job is None:
        return False
    stop_heartbeat = threading.Event()

    def heartbeat():
        while not stop_heartbeat.wait(HEARTBEAT_SECONDS):
            try:
                if not renew_lease(job["job_id"], job["lease_token"]):
                    return
                record_worker_heartbeat("running")
            except Exception:
                # Final fenced updates still prevent stale state transitions.
                return

    thread = threading.Thread(target=heartbeat, name="iilp-lease-heartbeat", daemon=True)
    thread.start()
    try:
        sender(job)
    except Exception as exc:
        stop_heartbeat.set()
        thread.join(timeout=max(1, HEARTBEAT_SECONDS + 1))
        _mark_failure(job, exc)
        return True
    finally:
        stop_heartbeat.set()
        thread.join(timeout=max(1, HEARTBEAT_SECONDS + 1))
    _mark_delivered(job)
    return True


def record_worker_heartbeat(status: str) -> None:
    """Upsert this worker's liveness without storing secrets or payloads."""
    current = stamp(datetime.now(timezone.utc))
    with gateway.connect_db() as conn:
        conn.execute(
            """INSERT INTO worker_heartbeats(worker_id, hostname, status, started_at, last_seen_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(worker_id) DO UPDATE SET
                   hostname=excluded.hostname, status=excluded.status,
                   last_seen_at=excluded.last_seen_at""",
            (WORKER_ID, socket.gethostname(), status, stamp(WORKER_STARTED_AT), current),
        )


def main():
    import importlib
    adapter = os.getenv("IILP_DELIVERY_ADAPTER", "")
    if ":" not in adapter:
        raise SystemExit("Set IILP_DELIVERY_ADAPTER=module:function to an approved HTTPS delivery adapter.")
    module_name, function_name = adapter.split(":", 1)
    sender = getattr(importlib.import_module(module_name), function_name)
    poll_seconds = max(1, int(os.getenv("IILP_DELIVERY_POLL_SECONDS", "2")))
    stopping = threading.Event()

    def request_shutdown(signum, frame):
        stopping.set()

    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)
    record_worker_heartbeat("running")
    try:
        while not stopping.is_set():
            record_worker_heartbeat("running")
            if not process_one(sender):
                stopping.wait(poll_seconds)
    finally:
        record_worker_heartbeat("stopping")
        record_worker_heartbeat("stopped")


if __name__ == "__main__":
    main()
