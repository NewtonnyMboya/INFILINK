"""Durable, deduplicated IILP operational alert notifications.

Run as a separately supervised process with: python alert_dispatcher.py
Alert state transitions are enqueued by the authenticated gateway sync endpoint.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import signal
import smtplib
import ssl
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from urllib.parse import urlsplit

import app as gateway
import database
from https_adapter import _post_https

MAX_ATTEMPTS = max(1, int(os.getenv("IILP_ALERT_MAX_ATTEMPTS", "8")))
LEASE_SECONDS = max(15, int(os.getenv("IILP_ALERT_LEASE_SECONDS", "60")))
POLL_SECONDS = max(1, int(os.getenv("IILP_ALERT_DISPATCH_POLL_SECONDS", "3")))


def now() -> datetime:
    return datetime.now(timezone.utc)


def stamp(value: datetime) -> str:
    return value.isoformat()


def configured_channels() -> list[str]:
    channels = []
    if (os.getenv("IILP_ALERT_WEBHOOK_URL", "").strip()
            and os.getenv("IILP_ALERT_ALLOWED_WEBHOOK_HOSTS", "").strip()):
        channels.append("webhook")
    if all(os.getenv(name, "").strip() for name in (
        "IILP_ALERT_SMTP_HOST", "IILP_ALERT_EMAIL_FROM", "IILP_ALERT_EMAIL_TO"
    )):
        channels.append("email")
    return channels


def _enqueue(conn, alert_code: str, version: int, event_type: str,
             severity: str, message: str, occurred_at: str) -> int:
    payload = {
        "event": event_type,
        "alert_code": alert_code,
        "severity": severity,
        "message": message,
        "transition_version": version,
        "occurred_at": occurred_at,
    }
    inserted = 0
    for channel in configured_channels():
        cursor = conn.execute(
            """INSERT INTO alert_notification_jobs
               (alert_code, transition_version, event_type, channel, payload_json,
                status, attempt_count, available_at, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)
               ON CONFLICT(alert_code, transition_version, channel) DO NOTHING""",
            (alert_code, version, event_type, channel,
             json.dumps(payload, separators=(",", ":"), sort_keys=True),
             occurred_at, occurred_at, occurred_at),
        )
        inserted += max(0, cursor.rowcount)
    return inserted


def synchronize_alerts(alerts: list[dict]) -> dict[str, int]:
    """Persist firing/resolution transitions and enqueue one job per channel."""
    current = {item["code"]: item for item in alerts}
    timestamp = stamp(now())
    queued = 0
    fired = 0
    resolved = 0
    with gateway.connect_db() as conn:
        if database.IS_POSTGRES:
            conn.execute("SELECT pg_advisory_xact_lock(?)", (814731902615,))
        else:
            conn.execute("BEGIN IMMEDIATE")
        states = conn.execute(
            "SELECT alert_code, severity, message, active, transition_version FROM operations_alert_states"
        ).fetchall()
        previous = {row["alert_code"]: dict(row) for row in states}

        for code, alert in current.items():
            old = previous.get(code)
            if old is None:
                version = 1
                conn.execute(
                    """INSERT INTO operations_alert_states
                       (alert_code, severity, message, active, transition_version,
                        first_seen_at, last_seen_at, resolved_at)
                       VALUES (?, ?, ?, 1, ?, ?, ?, NULL)""",
                    (code, alert["severity"], alert["message"], version, timestamp, timestamp),
                )
                queued += _enqueue(conn, code, version, "firing",
                                   alert["severity"], alert["message"], timestamp)
                fired += 1
            elif not old["active"]:
                version = int(old["transition_version"]) + 1
                conn.execute(
                    """UPDATE operations_alert_states
                       SET severity=?, message=?, active=1, transition_version=?,
                           first_seen_at=?, last_seen_at=?, resolved_at=NULL
                       WHERE alert_code=?""",
                    (alert["severity"], alert["message"], version, timestamp, timestamp, code),
                )
                queued += _enqueue(conn, code, version, "firing",
                                   alert["severity"], alert["message"], timestamp)
                fired += 1
            else:
                conn.execute(
                    """UPDATE operations_alert_states
                       SET severity=?, message=?, last_seen_at=?
                       WHERE alert_code=? AND active=1""",
                    (alert["severity"], alert["message"], timestamp, code),
                )
                # Enqueue newly configured channels for alerts that are already active.
                queued += _enqueue(conn, code, int(old["transition_version"]), "firing",
                                   alert["severity"], alert["message"], timestamp)

        for code, old in previous.items():
            if old["active"] and code not in current:
                version = int(old["transition_version"]) + 1
                conn.execute(
                    """UPDATE operations_alert_states
                       SET active=0, transition_version=?, resolved_at=?, last_seen_at=?
                       WHERE alert_code=? AND active=1""",
                    (version, timestamp, timestamp, code),
                )
                queued += _enqueue(conn, code, version, "resolved",
                                   old["severity"], old["message"], timestamp)
                resolved += 1
    return {"fired": fired, "resolved": resolved, "notifications_queued": queued}


def _send_webhook(payload: dict, event_key: str) -> None:
    endpoint = os.getenv("IILP_ALERT_WEBHOOK_URL", "").strip()
    parsed = urlsplit(endpoint)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Alert webhook port is invalid") from exc
    host = (parsed.hostname or "").lower().rstrip(".")
    allowed = {
        value.strip().lower().rstrip(".")
        for value in os.getenv("IILP_ALERT_ALLOWED_WEBHOOK_HOSTS", "").split(",")
        if value.strip()
    }
    if (parsed.scheme != "https" or not host or port not in (None, 443)
            or parsed.username is not None or parsed.password is not None
            or parsed.fragment or host not in allowed):
        raise ValueError("Alert webhook must be HTTPS on port 443 and its host must be allowlisted")
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json",
               "Idempotency-Key": event_key}
    signing_secret = os.getenv("IILP_ALERT_WEBHOOK_SIGNING_SECRET", "")
    if signing_secret:
        if len(signing_secret) < 32:
            raise ValueError("Alert webhook signing secret is too short")
        timestamp = str(int(time.time()))
        nonce = uuid.uuid4().hex
        canonical = (timestamp.encode() + b"\n" + nonce.encode() + b"\n"
                     + event_key.encode() + b"\n" + body)
        headers["X-INFILINK-Timestamp"] = timestamp
        headers["X-INFILINK-Nonce"] = nonce
        import hmac
        headers["X-INFILINK-Signature"] = hmac.new(
            signing_secret.encode(), canonical, hashlib.sha256
        ).hexdigest()
    token = os.getenv("IILP_ALERT_WEBHOOK_BEARER_TOKEN", "")
    if token:
        if "\r" in token or "\n" in token:
            raise ValueError("Alert webhook credential is invalid")
        headers["Authorization"] = "Bearer " + token
    timeout = float(os.getenv("IILP_ALERT_WEBHOOK_TIMEOUT_SECONDS", "10"))
    if not 1 <= timeout <= 60:
        raise ValueError("Alert webhook timeout must be between 1 and 60 seconds")
    status_code, _ = _post_https(endpoint, body, headers, timeout)
    if status_code < 200 or status_code >= 300:
        raise RuntimeError("Alert webhook returned a non-success status")


def _send_email(payload: dict) -> None:
    host = os.environ["IILP_ALERT_SMTP_HOST"]
    port = int(os.getenv("IILP_ALERT_SMTP_PORT", "587"))
    timeout = float(os.getenv("IILP_ALERT_SMTP_TIMEOUT_SECONDS", "10"))
    if not 1 <= port <= 65535 or not 1 <= timeout <= 60:
        raise ValueError("Alert SMTP port or timeout is outside the permitted range")
    message = EmailMessage()
    message["From"] = os.environ["IILP_ALERT_EMAIL_FROM"]
    message["To"] = os.environ["IILP_ALERT_EMAIL_TO"]
    message["Subject"] = f"IILP {payload['event']}: {payload['alert_code']}"
    message.set_content(
        "INFILINK IILP operational alert\n\n"
        f"Event: {payload['event']}\n"
        f"Code: {payload['alert_code']}\n"
        f"Severity: {payload['severity']}\n"
        f"Message: {payload['message']}\n"
        f"Transition: {payload['transition_version']}\n"
        f"Occurred at: {payload['occurred_at']}\n"
    )
    username = os.getenv("IILP_ALERT_SMTP_USERNAME", "")
    password = os.getenv("IILP_ALERT_SMTP_PASSWORD", "")
    implicit_tls = os.getenv("IILP_ALERT_SMTP_IMPLICIT_TLS", "false").lower() in ("1", "true", "yes")
    context = ssl.create_default_context()
    if implicit_tls:
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as smtp:
            if username:
                smtp.login(username, password)
            smtp.send_message(message)
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as smtp:
            smtp.ehlo()
            smtp.starttls(context=context)
            smtp.ehlo()
            if username:
                smtp.login(username, password)
            smtp.send_message(message)


def send_notification(channel: str, payload: dict, event_key: str) -> None:
    if channel == "webhook":
        _send_webhook(payload, event_key)
    elif channel == "email":
        _send_email(payload)
    else:
        raise ValueError("Unsupported alert notification channel")


def claim_one() -> dict | None:
    current = now()
    current_text = stamp(current)
    expiry = stamp(current + timedelta(seconds=LEASE_SECONDS))
    token = uuid.uuid4().hex
    with gateway.connect_db() as conn:
        if not database.IS_POSTGRES:
            conn.execute("BEGIN IMMEDIATE")
        query = """SELECT id, alert_code, transition_version, channel, payload_json, attempt_count
                   FROM alert_notification_jobs
                   WHERE (status='pending' AND available_at<=?)
                      OR (status='processing' AND lease_expires_at<=?)
                   ORDER BY id LIMIT 1"""
        if database.IS_POSTGRES:
            query += " FOR UPDATE SKIP LOCKED"
        row = conn.execute(query, (current_text, current_text)).fetchone()
        if row is None:
            return None
        attempt = int(row["attempt_count"]) + 1
        conn.execute(
            """UPDATE alert_notification_jobs
               SET status='processing', attempt_count=?, lease_expires_at=?,
                   lease_token=?, updated_at=? WHERE id=?""",
            (attempt, expiry, token, current_text, row["id"]),
        )
    payload = json.loads(row["payload_json"])
    key = hashlib.sha256(
        f"{row['alert_code']}\n{row['transition_version']}\n{row['channel']}".encode()
    ).hexdigest()
    return {"job_id": row["id"], "channel": row["channel"], "payload": payload,
            "attempt": attempt, "lease_token": token, "event_key": key}


def _finish(job: dict, error: Exception | None = None) -> bool:
    current = now()
    current_text = stamp(current)
    if error is None:
        state, available, safe_error = "delivered", current_text, None
    elif job["attempt"] >= MAX_ATTEMPTS:
        state, available, safe_error = "failed", current_text, "Notification delivery retry budget exhausted"
    else:
        state = "pending"
        delay = min(3600, 5 * (2 ** (job["attempt"] - 1)))
        available = stamp(current + timedelta(seconds=delay))
        safe_error = "Notification channel delivery failed"
    with gateway.connect_db() as conn:
        cursor = conn.execute(
            """UPDATE alert_notification_jobs
               SET status=?, available_at=?, last_error=?, updated_at=?,
                   lease_expires_at=NULL, lease_token=NULL
               WHERE id=? AND status='processing' AND lease_token=? AND lease_expires_at>?""",
            (state, available, safe_error, current_text, job["job_id"],
             job["lease_token"], current_text),
        )
        return cursor.rowcount == 1


def process_one() -> bool:
    job = claim_one()
    if job is None:
        return False
    try:
        send_notification(job["channel"], job["payload"], job["event_key"])
    except Exception as exc:
        _finish(job, exc)
    else:
        _finish(job)
    return True


def main() -> None:
    stopping = threading.Event()
    logger = logging.getLogger("iilp.alert_dispatcher")

    def request_shutdown(signum, frame):
        stopping.set()

    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)
    while not stopping.is_set():
        try:
            synchronize_alerts(gateway.operations_metrics()["alerts"])
        except Exception as exc:
            logger.error("Alert state synchronization failed (%s)", type(exc).__name__)
        try:
            if not process_one():
                stopping.wait(POLL_SECONDS)
        except Exception as exc:
            logger.error("Alert notification dispatch cycle failed (%s)", type(exc).__name__)
            stopping.wait(POLL_SECONDS)


if __name__ == "__main__":
    main()
