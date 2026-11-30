"""IILP transactional outbox worker.

The worker is transport-agnostic. Configure an HTTPS delivery adapter before
running it; no messages are silently marked delivered without a successful
adapter response.
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

import app as gateway
from database import IS_POSTGRES

MAX_ATTEMPTS = int(os.getenv("IILP_DELIVERY_MAX_ATTEMPTS", "8"))
LEASE_SECONDS = int(os.getenv("IILP_DELIVERY_LEASE_SECONDS", "300"))


def now():
    return datetime.now(timezone.utc)


def stamp(value):
    return value.isoformat()


def claim_one():
    """Atomically lease one ready job; safe against two local workers racing."""
    current = now()
    lease_expiry = stamp(current + timedelta(seconds=LEASE_SECONDS))
    with gateway.connect_db() as conn:
        if not IS_POSTGRES:
            conn.execute("BEGIN IMMEDIATE")
        query = """SELECT id, partner_id, message_id, attempt_count
                   FROM delivery_jobs
                   WHERE (status='pending' AND available_at<=?)
                      OR (status='processing' AND lease_expires_at<=?)
                   ORDER BY id LIMIT 1"""
        if IS_POSTGRES:
            query += " FOR UPDATE SKIP LOCKED"
        row = conn.execute(query, (stamp(current), stamp(current))).fetchone()
        if row is None:
            return None
        attempt = row["attempt_count"] + 1
        conn.execute(
            """UPDATE delivery_jobs
               SET status='processing', attempt_count=?, updated_at=?, lease_expires_at=?
               WHERE id=?""",
            (attempt, stamp(current), lease_expiry, row["id"]),
        )
        message = conn.execute(
            """SELECT destination, message_type, timestamp, payload_json
               FROM messages WHERE partner_id=? AND message_id=?""",
            (row["partner_id"], row["message_id"]),
        ).fetchone()
    if message is None:
        raise RuntimeError("Outbox job references a missing message")
    return {
        "job_id": row["id"],
        "partner_id": row["partner_id"],
        "message_id": row["message_id"],
        "attempt": attempt,
        "destination": message["destination"],
        "message_type": message["message_type"],
        "timestamp": message["timestamp"],
        "payload": json.loads(message["payload_json"]),
    }


def process_one(sender: Callable[[dict], None]) -> bool:
    """Deliver one job. sender must raise on any non-acknowledged delivery."""
    job = claim_one()
    if job is None:
        return False
    current = stamp(now())
    try:
        sender(job)
    except Exception as exc:
        error = f"{type(exc).__name__}: delivery adapter failed"[:240]
        if job["attempt"] >= MAX_ATTEMPTS:
            state = "failed"
            available = current
        else:
            state = "pending"
            delay = min(3600, 5 * (2 ** (job["attempt"] - 1)))
            available = stamp(now() + timedelta(seconds=delay))
        with gateway.connect_db() as conn:
            conn.execute(
                """UPDATE delivery_jobs
                   SET status=?, available_at=?, last_error=?, updated_at=?, lease_expires_at=NULL
                   WHERE id=? AND status='processing'""",
                (state, available, error, current, job["job_id"]),
            )
        gateway.audit_event(job["partner_id"], "delivery.attempt", state, error)
        return True

    with gateway.connect_db() as conn:
        conn.execute(
            """UPDATE delivery_jobs
               SET status='delivered', last_error=NULL, updated_at=?, lease_expires_at=NULL
               WHERE id=? AND status='processing'""",
            (current, job["job_id"]),
        )
    gateway.audit_event(job["partner_id"], "delivery.attempt", "delivered", "Downstream adapter acknowledged delivery")
    return True


def main():
    import importlib

    adapter = os.getenv("IILP_DELIVERY_ADAPTER", "")
    if ":" not in adapter:
        raise SystemExit("Set IILP_DELIVERY_ADAPTER=module:function to an approved HTTPS delivery adapter.")
    module_name, function_name = adapter.split(":", 1)
    sender = getattr(importlib.import_module(module_name), function_name)
    poll_seconds = max(1, int(os.getenv("IILP_DELIVERY_POLL_SECONDS", "2")))
    while True:
        if not process_one(sender):
            time.sleep(poll_seconds)


if __name__ == "__main__":
    main()
