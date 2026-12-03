"""Initial secure IILP Gateway API.

Run locally with:
  pip install -r requirements.txt
  export IILP_ADMIN_KEY='replace-with-a-long-random-admin-key'
  export IILP_TOKEN_PEPPER='replace-with-a-different-long-random-secret'
  uvicorn app:app --host 127.0.0.1 --port 8080

For production, use PostgreSQL, TLS termination, managed secrets, backups,
monitoring and a security review. SQLite is the local-development default.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
import ipaddress
import socket
from urllib.parse import urlsplit
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from database import DATABASE_URL, INTEGRITY_ERRORS, IS_POSTGRES as DATABASE_IS_POSTGRES, connect_db as database_connect_db, increment_usage, init_db as database_init_db
from sentinel_client import emit_sentinel_event

APP_VERSION = "0.1.0"
DB_PATH = os.getenv("IILP_DB_PATH", "iilp.sqlite3")
MAX_MESSAGE_BYTES = int(os.getenv("IILP_MAX_MESSAGE_BYTES", "98304"))
MAX_CLOCK_SKEW_SECONDS = int(os.getenv("IILP_MAX_CLOCK_SKEW_SECONDS", "300"))
ADMIN_KEY = os.getenv("IILP_ADMIN_KEY", "")
TOKEN_PEPPER = os.getenv("IILP_TOKEN_PEPPER", "")
DEFAULT_RATE_LIMIT = int(os.getenv("IILP_RATE_LIMIT_PER_MINUTE", "60"))
DEFAULT_DAILY_QUOTA = int(os.getenv("IILP_DAILY_MESSAGE_QUOTA", "10000"))

app = FastAPI(
    title="INFILINK IILP Gateway",
    version=APP_VERSION,
    description="Partner-authenticated message gateway for the IILP protocol.",
)


def connect_db():
    return database_connect_db(DB_PATH)


def init_db() -> None:
    database_init_db(DB_PATH)


@app.on_event("startup")
def startup() -> None:
    init_db()


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat()


def audit_event(partner_id: str | None, event_type: str, outcome: str, detail: str) -> None:
    with connect_db() as conn:
        conn.execute("INSERT INTO audit_events(partner_id,event_type,outcome,detail,created_at) VALUES (?,?,?,?,?)",
                     (partner_id,event_type,outcome,detail[:240],iso_now()))
    emit_sentinel_event(event_type, outcome, partner_id)


def require_secret_config() -> None:
    if len(ADMIN_KEY) < 32 or len(TOKEN_PEPPER) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Gateway administrator/token secrets are not configured securely.",
        )


def bearer_value(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer authentication required.")
    value = authorization[7:].strip()
    if not value:
        raise HTTPException(status_code=401, detail="Bearer authentication required.")
    return value


def require_admin(authorization: str | None = Header(default=None)) -> None:
    require_secret_config()
    supplied = bearer_value(authorization)
    if not hmac.compare_digest(supplied, ADMIN_KEY):
        raise HTTPException(status_code=403, detail="Administrator authentication failed.")


def token_digest(token: str) -> str:
    require_secret_config()
    return hmac.new(TOKEN_PEPPER.encode(), token.encode(), hashlib.sha256).hexdigest()


def authenticated_partner(authorization: str | None = Header(default=None)) -> dict[str, str]:
    raw_token = bearer_value(authorization)
    digest = token_digest(raw_token)
    with connect_db() as conn:
        row = conn.execute(
            "SELECT partner_id, display_name, status, rate_limit_per_minute, daily_quota FROM partners WHERE token_hash = ?",
            (digest,),
        ).fetchone()
    if row is None or row["status"] != "active":
        raise HTTPException(status_code=401, detail="Invalid or revoked partner credential.")
    result = dict(row)
    result["_token"] = raw_token
    return result


def verify_partner_signature(partner, raw, timestamp_header, nonce, signature):
    if not timestamp_header or not nonce or not signature:
        raise HTTPException(status_code=401, detail="IILP request signature headers are required.")
    if len(nonce) < 16 or len(nonce) > 128 or not all(c.isalnum() or c in "-_." for c in nonce):
        raise HTTPException(status_code=400, detail="Invalid IILP nonce.")
    try:
        request_timestamp = int(timestamp_header)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid IILP request timestamp.")
    if abs(int(time.time()) - request_timestamp) > MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="IILP request signature timestamp is outside the allowed window.")
    canonical = timestamp_header.encode() + b"\n" + nonce.encode() + b"\n" + raw
    expected = hmac.new(partner["_token"].encode(), canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature.lower()):
        raise HTTPException(status_code=401, detail="Invalid IILP request signature.")
    try:
        with connect_db() as conn:
            conn.execute(
                "INSERT INTO request_nonces(partner_id, nonce, request_timestamp, created_at) VALUES (?, ?, ?, ?)",
                (partner["partner_id"], nonce, request_timestamp, iso_now()),
            )
            conn.execute("DELETE FROM request_nonces WHERE request_timestamp < ?",
                         (int(time.time()) - MAX_CLOCK_SKEW_SECONDS * 2,))
    except INTEGRITY_ERRORS:
        raise HTTPException(status_code=409, detail="IILP request nonce has already been used.")


class PartnerCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    partner_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
    display_name: str = Field(min_length=2, max_length=120)
    rate_limit_per_minute: int = Field(default=60, ge=1, le=10000)
    daily_quota: int = Field(default=10000, ge=1, le=10000000)


class DestinationPolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    destination_key: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")
    allowed_message_types: list[str] = Field(min_length=1, max_length=100)
    enabled: bool = True

    @classmethod
    def validate_message_types(cls, values):
        return values


class IILPNameCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=63, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
    destination_url: str = Field(min_length=12, max_length=2048)
    expires_at: datetime | None = None
    owner_ref: str | None = Field(default=None, max_length=128)


def validate_iilp_destination(destination_url: str) -> str:
    """Accept only HTTPS FQDNs whose current DNS answers are globally routable."""
    try:
        parsed = urlsplit(destination_url)
        if (parsed.scheme.lower() != "https" or not parsed.hostname or
                parsed.username is not None or parsed.password is not None or
                parsed.fragment or parsed.port not in (None, 443)):
            raise ValueError("Destination must be a credential-free HTTPS URL on port 443.")
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        if "." not in host or host in {"localhost", "metadata.google.internal"} or host.endswith(".local"):
            raise ValueError("Destination hostname is not a public fully-qualified domain.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("IP-literal destinations are not permitted.")
        answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        addresses = {item[4][0].split("%", 1)[0] for item in answers}
        if not addresses or any(not ipaddress.ip_address(value).is_global for value in addresses):
            raise ValueError("Destination DNS must resolve only to globally routable addresses.")
        return parsed.geturl()
    except (UnicodeError, OSError, ValueError) as exc:
        raise ValueError("Destination URL failed the IILP public HTTPS destination policy.") from exc


class MessageEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    messageId: str = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    source: str | None = Field(default=None, max_length=128)
    destination: str = Field(min_length=1, max_length=128)
    messageType: str = Field(min_length=1, max_length=128)
    timestamp: datetime
    payload: dict[str, Any]


@app.post("/api/iilp/v1/names", status_code=201, dependencies=[Depends(require_admin)])
def register_iilp_name(body: IILPNameCreate) -> dict[str, Any]:
    name = body.name.lower()
    if body.expires_at and body.expires_at.tzinfo is None:
        raise HTTPException(status_code=422, detail="expires_at must include a timezone.")
    if body.expires_at and body.expires_at <= utc_now():
        raise HTTPException(status_code=422, detail="expires_at must be in the future.")
    try:
        destination = validate_iilp_destination(body.destination_url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    now = iso_now()
    expires_at = body.expires_at.astimezone(timezone.utc).isoformat() if body.expires_at else None
    with connect_db() as conn:
        conn.execute(
            """INSERT INTO iilp_names
               (name, destination_url, status, created_at, updated_at, expires_at,
                revoked_at, owner_ref, registry_version)
               VALUES (?, ?, 'active', ?, ?, ?, NULL, ?, 1)
               ON CONFLICT(name) DO UPDATE SET
                 destination_url=excluded.destination_url,
                 status='active', updated_at=excluded.updated_at,
                 expires_at=excluded.expires_at, revoked_at=NULL,
                 owner_ref=excluded.owner_ref,
                 registry_version=iilp_names.registry_version+1""",
            (name, destination, now, now, expires_at, body.owner_ref),
        )
        row = conn.execute(
            "SELECT name, status, created_at, updated_at, expires_at, registry_version FROM iilp_names WHERE name=?",
            (name,),
        ).fetchone()
    audit_event(None, "iilp.name.registered", "success", f"Registry entry updated: {name}")
    return dict(row)


@app.get("/api/iilp/v1/names", dependencies=[Depends(require_admin)])
def list_iilp_names(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, list[dict[str, Any]]]:
    with connect_db() as conn:
        rows = conn.execute(
            """SELECT name, status, created_at, updated_at, expires_at, revoked_at,
                      registry_version
               FROM iilp_names ORDER BY name LIMIT ?""", (limit,)
        ).fetchall()
    return {"names": [dict(row) for row in rows]}


@app.post("/api/iilp/v1/names/{name}/revoke", dependencies=[Depends(require_admin)])
def revoke_iilp_name(name: str) -> dict[str, str]:
    canonical = name.lower()
    if not canonical or len(canonical) > 63:
        raise HTTPException(status_code=404, detail="IILP name not found.")
    now = iso_now()
    with connect_db() as conn:
        cursor = conn.execute(
            """UPDATE iilp_names SET status='revoked', revoked_at=?, updated_at=?,
                      registry_version=registry_version+1
               WHERE name=? AND status='active'""", (now, now, canonical)
        )
    if cursor.rowcount != 1:
        raise HTTPException(status_code=404, detail="IILP name not found.")
    audit_event(None, "iilp.name.revoked", "success", f"Registry entry revoked: {canonical}")
    return {"name": canonical, "status": "revoked"}


@app.get("/api/iilp/v1/resolve/{name}")
def resolve_iilp_name(name: str) -> dict[str, Any]:
    """Public read-only resolution; never fetches or proxies the destination."""
    if os.getenv("IILP_BROWSER_RESOLUTION_ENABLED", "false").lower() not in {"1", "true", "yes"}:
        raise HTTPException(status_code=503, detail="IILP browser resolution is not enabled.")
    canonical = name.lower()
    if not canonical or len(canonical) > 63:
        raise HTTPException(status_code=404, detail="IILP name not found.")
    with connect_db() as conn:
        row = conn.execute(
            """SELECT name, destination_url, status, expires_at, registry_version
               FROM iilp_names WHERE name=?""", (canonical,)
        ).fetchone()
    if row is None or row["status"] != "active":
        raise HTTPException(status_code=404, detail="IILP name not found.")
    if row["expires_at"]:
        expiry = datetime.fromisoformat(row["expires_at"])
        if expiry.tzinfo is None or expiry <= utc_now():
            raise HTTPException(status_code=404, detail="IILP name not found.")
    try:
        destination = validate_iilp_destination(row["destination_url"])
    except ValueError:
        audit_event(None, "iilp.name.resolve", "destination_rejected", f"Unsafe destination for {canonical}")
        raise HTTPException(status_code=404, detail="IILP name not found.")
    audit_event(None, "iilp.name.resolve", "success", f"Resolved registry name: {canonical}")
    return {
        "status": "resolved", "canonical": canonical,
        "destination": destination, "expires_at": row["expires_at"],
        "registry_version": row["registry_version"],
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "iilp-gateway", "version": APP_VERSION}


@app.get("/ready")
def readiness() -> dict[str, str]:
    """Readiness probe: fail when the configured database is unavailable."""
    try:
        with connect_db() as conn:
            conn.execute("SELECT 1").fetchone()
            version = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations"
            ).fetchone()["version"]
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Gateway database is unavailable.") from exc
    return {"status": "ready", "database": "ok", "schema_version": str(version)}


@app.get("/api/iilp/v1/operations/metrics", dependencies=[Depends(require_admin)])
def operations_metrics() -> dict[str, Any]:
    """Return privacy-safe queue, destination and alert metrics."""
    from datetime import timedelta

    now = utc_now()
    recent_cutoff = (now - timedelta(hours=24)).isoformat()
    stale_cutoff = (now - timedelta(seconds=int(os.getenv("IILP_ALERT_WORKER_STALE_SECONDS", "120")))).isoformat()
    pending_age_threshold = max(1, int(os.getenv("IILP_ALERT_PENDING_AGE_SECONDS", "300")))
    success_rate_threshold = min(1.0, max(0.0, float(os.getenv("IILP_ALERT_MIN_SUCCESS_RATE", "0.95"))))
    with connect_db() as conn:
        rows = conn.execute(
            "SELECT status, COUNT(*) AS count FROM delivery_jobs GROUP BY status"
        ).fetchall()
        pending = conn.execute(
            "SELECT created_at FROM delivery_jobs WHERE status='pending' ORDER BY created_at ASC LIMIT 1"
        ).fetchone()
        retried = conn.execute(
            "SELECT COUNT(*) AS count FROM delivery_jobs WHERE attempt_count > 1"
        ).fetchone()["count"]
        exhausted = conn.execute(
            "SELECT COUNT(*) AS count FROM delivery_jobs WHERE status='failed' AND attempt_count > 0"
        ).fetchone()["count"]
        workers = conn.execute(
            """SELECT worker_id, hostname, status, started_at, last_seen_at
               FROM worker_heartbeats ORDER BY last_seen_at DESC"""
        ).fetchall()
        delivered = conn.execute(
            "SELECT created_at, updated_at FROM delivery_jobs WHERE status='delivered' ORDER BY id DESC LIMIT 1000"
        ).fetchall()
        destinations = conn.execute(
            """SELECT m.destination,
                      COUNT(*) AS total_jobs,
                      SUM(CASE WHEN j.status='pending' THEN 1 ELSE 0 END) AS pending,
                      SUM(CASE WHEN j.status='processing' THEN 1 ELSE 0 END) AS processing,
                      SUM(CASE WHEN j.status='delivered' THEN 1 ELSE 0 END) AS delivered,
                      SUM(CASE WHEN j.status='failed' THEN 1 ELSE 0 END) AS failed,
                      SUM(j.attempt_count) AS delivery_attempts,
                      SUM(CASE WHEN j.attempt_count > 1 THEN 1 ELSE 0 END) AS retried_jobs
               FROM delivery_jobs j
               JOIN messages m ON m.partner_id=j.partner_id AND m.message_id=j.message_id
               GROUP BY m.destination ORDER BY m.destination"""
        ).fetchall()
        recent = conn.execute(
            """SELECT
                 COUNT(*) AS completed,
                 SUM(CASE WHEN status='delivered' THEN 1 ELSE 0 END) AS delivered,
                 SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END) AS failed
               FROM delivery_jobs WHERE status IN ('delivered','failed') AND updated_at>=?""",
            (recent_cutoff,),
        ).fetchone()
    counts = {name: 0 for name in ("pending", "processing", "delivered", "failed")}
    counts.update({row["status"]: row["count"] for row in rows})
    oldest_age = None
    if pending:
        oldest = datetime.fromisoformat(pending["created_at"])
        oldest_age = max(0, int((now - oldest).total_seconds()))
    latencies = []
    for row in delivered:
        try:
            start = datetime.fromisoformat(row["created_at"])
            end = datetime.fromisoformat(row["updated_at"])
            latencies.append(max(0, (end - start).total_seconds()))
        except (TypeError, ValueError):
            continue

    destination_metrics = []
    for row in destinations:
        item = dict(row)
        completed = item["delivered"] + item["failed"]
        item["success_rate"] = round(item["delivered"] / completed, 4) if completed else None
        destination_metrics.append(item)

    recent_completed = int(recent["completed"] or 0)
    recent_delivered = int(recent["delivered"] or 0)
    recent_failed = int(recent["failed"] or 0)
    recent_success_rate = round(recent_delivered / recent_completed, 4) if recent_completed else None
    worker_metrics = [dict(row) for row in workers]
    fresh_running_workers = [
        worker for worker in worker_metrics
        if worker["status"] == "running" and worker["last_seen_at"] >= stale_cutoff
    ]

    alerts = []
    if oldest_age is not None and oldest_age >= pending_age_threshold:
        alerts.append({
            "code": "pending_queue_age",
            "severity": "warning",
            "message": "The oldest pending delivery has exceeded the configured age threshold.",
            "observed_seconds": oldest_age,
            "threshold_seconds": pending_age_threshold,
        })
    if counts["failed"] > 0:
        alerts.append({
            "code": "delivery_jobs_failed",
            "severity": "critical",
            "message": "One or more delivery jobs are permanently failed and require operator review.",
            "observed_count": counts["failed"],
        })
    if recent_completed >= 5 and recent_success_rate is not None and recent_success_rate < success_rate_threshold:
        alerts.append({
            "code": "delivery_success_rate_low",
            "severity": "warning",
            "message": "The 24-hour delivery success rate is below the configured threshold.",
            "observed_rate": recent_success_rate,
            "threshold_rate": success_rate_threshold,
            "sample_size": recent_completed,
        })
    if (counts["pending"] + counts["processing"]) > 0 and not fresh_running_workers:
        alerts.append({
            "code": "delivery_worker_unavailable",
            "severity": "critical",
            "message": "Delivery work is queued but no fresh running worker heartbeat is present.",
            "stale_after_seconds": int(os.getenv("IILP_ALERT_WORKER_STALE_SECONDS", "120")),
        })

    return {
        "queue": counts,
        "oldest_pending_age_seconds": oldest_age,
        "jobs_retried": retried,
        "retry_exhausted_jobs": exhausted,
        "average_delivery_latency_seconds": round(sum(latencies) / len(latencies), 3) if latencies else None,
        "delivery_24h": {
            "completed": recent_completed,
            "delivered": recent_delivered,
            "failed": recent_failed,
            "success_rate": recent_success_rate,
        },
        "destinations": destination_metrics,
        "workers": worker_metrics,
        "alerts": alerts,
    }


@app.post("/api/iilp/v1/operations/alerts/synchronize", dependencies=[Depends(require_admin)])
def synchronize_operational_alerts() -> dict[str, int]:
    """Persist current alert firing/resolution transitions and enqueue notifications."""
    from alert_dispatcher import synchronize_alerts

    metrics = operations_metrics()
    return synchronize_alerts(metrics["alerts"])


@app.get("/api/iilp/v1/operations/alerts", dependencies=[Depends(require_admin)])
def operational_alert_history() -> dict[str, list[dict[str, Any]]]:
    """Expose alert lifecycle and notification delivery state, never credentials."""
    with connect_db() as conn:
        states = conn.execute(
            """SELECT alert_code, severity, message, active, transition_version,
                      first_seen_at, last_seen_at, resolved_at
               FROM operations_alert_states ORDER BY active DESC, last_seen_at DESC"""
        ).fetchall()
        jobs = conn.execute(
            """SELECT id, alert_code, transition_version, event_type, channel,
                      status, attempt_count, last_error, created_at, updated_at
               FROM alert_notification_jobs ORDER BY id DESC LIMIT 200"""
        ).fetchall()
    return {
        "alerts": [{**dict(row), "active": bool(row["active"])} for row in states],
        "notifications": [dict(row) for row in jobs],
    }


@app.post("/api/iilp/v1/operations/alert-notifications/{job_id}/retry",
          dependencies=[Depends(require_admin)])
def retry_alert_notification(job_id: int) -> dict[str, Any]:
    """Requeue only a permanently failed alert notification."""
    current = iso_now()
    with connect_db() as conn:
        cursor = conn.execute(
            """UPDATE alert_notification_jobs
               SET status='pending', attempt_count=0, available_at=?,
                   lease_expires_at=NULL, lease_token=NULL, last_error=NULL, updated_at=?
               WHERE id=? AND status='failed'""",
            (current, current, job_id),
        )
    if cursor.rowcount != 1:
        raise HTTPException(status_code=404, detail="Failed alert notification not found.")
    audit_event(None, "alert.notification.retry", "success",
                f"Alert notification job {job_id} manually requeued")
    return {"job_id": job_id, "status": "pending"}


@app.post("/api/iilp/v1/partners", dependencies=[Depends(require_admin)], status_code=201)
def create_partner(body: PartnerCreate) -> dict[str, Any]:
    token = secrets.token_urlsafe(32)
    now = iso_now()
    try:
        with connect_db() as conn:
            conn.execute(
                """INSERT INTO partners(partner_id,display_name,token_hash,status,created_at,rate_limit_per_minute,daily_quota)
                   VALUES (?, ?, ?, 'active', ?, ?, ?)""",
                (body.partner_id,body.display_name,token_digest(token),now,body.rate_limit_per_minute,body.daily_quota),
            )
    except INTEGRITY_ERRORS:
        raise HTTPException(status_code=409, detail="Partner ID already exists.")
    audit_event(body.partner_id, "partner.registered", "success", "Partner credentials issued")
    # The plaintext token is returned once and is never stored.
    return {
        "partner_id": body.partner_id,
        "display_name": body.display_name,
        "status": "active",
        "created_at": now,
        "rate_limit_per_minute": body.rate_limit_per_minute,
        "daily_quota": body.daily_quota,
        "api_token": token,
        "warning": "Save this token securely; it cannot be retrieved again.",
    }


@app.get("/api/iilp/v1/audit", dependencies=[Depends(require_admin)])
def list_audit_events(limit: int = Query(default=100, ge=1, le=500), partner_id: str | None = Query(default=None, max_length=64)) -> dict[str, list[dict[str, Any]]]:
    sql = "SELECT id,partner_id,event_type,outcome,detail,created_at FROM audit_events"
    params: list[Any] = []
    if partner_id:
        sql += " WHERE partner_id=?"
        params.append(partner_id)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with connect_db() as conn:
        rows = conn.execute(sql, params).fetchall()
    return {"events": [dict(row) for row in rows]}


@app.get("/api/iilp/v1/partners", dependencies=[Depends(require_admin)])
def list_partners() -> dict[str, list[dict[str, str | None]]]:
    with connect_db() as conn:
        rows = conn.execute(
            """SELECT partner_id, display_name, status, created_at, revoked_at
               FROM partners ORDER BY created_at DESC"""
        ).fetchall()
    return {"partners": [dict(row) for row in rows]}


@app.post("/api/iilp/v1/partners/{partner_id}/revoke", dependencies=[Depends(require_admin)])
def revoke_partner(partner_id: str) -> dict[str, str]:
    with connect_db() as conn:
        cur = conn.execute(
            """UPDATE partners SET status='revoked', revoked_at=?
               WHERE partner_id=? AND status='active'""",
            (iso_now(), partner_id),
        )
    if cur.rowcount == 0:
        audit_event(partner_id, "partner.revoked", "not_found", "No active partner matched revoke request")
        raise HTTPException(status_code=404, detail="Active partner not found.")
    audit_event(partner_id, "partner.revoked", "success", "Partner credential revoked")
    return {"partner_id": partner_id, "status": "revoked"}


@app.post("/api/iilp/v1/partners/{partner_id}/destinations", dependencies=[Depends(require_admin)], status_code=201)
def configure_partner_destination(partner_id: str, body: DestinationPolicyCreate) -> dict[str, Any]:
    """Create or replace a partner's destination/message-type allowlist."""
    message_types = sorted(set(body.allowed_message_types))
    if any(not isinstance(item, str) or not item or len(item) > 128 for item in message_types):
        raise HTTPException(status_code=422, detail="Invalid allowed message type.")
    if "*" in message_types and len(message_types) != 1:
        raise HTTPException(status_code=422, detail="Wildcard must be the only allowed message type.")
    current = iso_now()
    with connect_db() as conn:
        partner = conn.execute("SELECT partner_id FROM partners WHERE partner_id=?", (partner_id,)).fetchone()
        if partner is None:
            raise HTTPException(status_code=404, detail="Partner not found.")
        conn.execute(
            """INSERT INTO partner_destinations
               (partner_id, destination_key, allowed_message_types, enabled, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(partner_id, destination_key) DO UPDATE SET
                 allowed_message_types=excluded.allowed_message_types,
                 enabled=excluded.enabled, updated_at=excluded.updated_at""",
            (partner_id, body.destination_key, json.dumps(message_types), int(body.enabled), current, current),
        )
    audit_event(partner_id, "destination.policy.updated", "success",
                f"Destination policy updated for {body.destination_key}")
    return {"partner_id": partner_id, "destination_key": body.destination_key,
            "allowed_message_types": message_types, "enabled": body.enabled}


@app.get("/api/iilp/v1/partners/{partner_id}/destinations", dependencies=[Depends(require_admin)])
def list_partner_destinations(partner_id: str) -> dict[str, list[dict[str, Any]]]:
    with connect_db() as conn:
        rows = conn.execute(
            """SELECT destination_key, allowed_message_types, enabled, created_at, updated_at
               FROM partner_destinations WHERE partner_id=? ORDER BY destination_key""",
            (partner_id,),
        ).fetchall()
    return {"destinations": [
        {**dict(row), "allowed_message_types": json.loads(row["allowed_message_types"]),
         "enabled": bool(row["enabled"])} for row in rows
    ]}


@app.post("/api/iilp/v1/partner/messages", status_code=201)
async def submit_message(
    request: Request,
    partner: dict[str, str] = Depends(authenticated_partner),
    x_iilp_timestamp: str | None = Header(default=None),
    x_iilp_nonce: str | None = Header(default=None),
    x_iilp_signature: str | None = Header(default=None),
) -> dict[str, str]:
    raw = await request.body()
    if len(raw) > MAX_MESSAGE_BYTES:
        raise HTTPException(status_code=413, detail="Message exceeds configured size limit.")
    try:
        verify_partner_signature(partner, raw, x_iilp_timestamp, x_iilp_nonce, x_iilp_signature)
    except HTTPException as exc:
        audit_event(partner["partner_id"], "message.signature", "rejected", exc.detail)
        raise
    try:
        body = MessageEnvelope.model_validate_json(raw)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="Invalid IILP message envelope.") from exc

    timestamp = body.timestamp
    if timestamp.tzinfo is None:
        raise HTTPException(status_code=422, detail="timestamp must include a timezone.")
    delta = abs((utc_now() - timestamp.astimezone(timezone.utc)).total_seconds())
    if delta > MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(status_code=422, detail="Message timestamp is outside the allowed clock window.")

    # Reserve usage and enqueue the message in one database transaction.
    # Atomic UPSERT counters are shared by all gateway replicas. An over-limit
    # attempt commits its counter; duplicate messages roll back the reservation.
    now = utc_now()
    minute_window = str(int(now.timestamp()) // 60)
    day_window = now.date().isoformat()
    payload_json = json.dumps(body.payload, separators=(",", ":"), sort_keys=True)
    received_at = iso_now()
    rate_limited = False
    daily_limited = False
    destination_denied = False
    message_type_denied = False
    try:
        with connect_db() as conn:
            # Lock policy changes out until the authorization decision and enqueue
            # commit together. SQLite needs an immediate writer transaction;
            # PostgreSQL uses a row-level share lock.
            if not DATABASE_IS_POSTGRES:
                conn.execute("BEGIN IMMEDIATE")
            policy_query = """SELECT allowed_message_types FROM partner_destinations
                              WHERE partner_id=? AND destination_key=? AND enabled=1"""
            if DATABASE_IS_POSTGRES:
                policy_query += " FOR SHARE"
            policy = conn.execute(
                policy_query, (partner["partner_id"], body.destination)
            ).fetchone()
            if policy is None:
                destination_denied = True
            else:
                allowed_types = json.loads(policy["allowed_message_types"])
                message_type_denied = "*" not in allowed_types and body.messageType not in allowed_types
            if not destination_denied and not message_type_denied:
                minute_count = increment_usage(conn, partner["partner_id"], "minute", minute_window)
                if minute_count > partner.get("rate_limit_per_minute", DEFAULT_RATE_LIMIT):
                    rate_limited = True
                else:
                    daily_count = increment_usage(conn, partner["partner_id"], "day", day_window)
                    if daily_count > partner.get("daily_quota", DEFAULT_DAILY_QUOTA):
                        daily_limited = True
                    else:
                        conn.execute(
                            """INSERT INTO messages
                               (partner_id, message_id, destination, message_type, timestamp,
                                payload_json, received_at)
                               VALUES (?, ?, ?, ?, ?, ?, ?)""",
                            (
                                partner["partner_id"], body.messageId, body.destination,
                                body.messageType, timestamp.astimezone(timezone.utc).isoformat(),
                                payload_json, received_at,
                            ),
                        )
                        conn.execute(
                            """INSERT INTO delivery_jobs
                               (partner_id, message_id, status, attempt_count, available_at, created_at, updated_at)
                               VALUES (?, ?, 'pending', 0, ?, ?, ?)""",
                            (partner["partner_id"], body.messageId, received_at, received_at, received_at),
                        )
    except INTEGRITY_ERRORS:
        audit_event(partner["partner_id"], "message.accepted", "duplicate", "Duplicate message identifier")
        raise HTTPException(status_code=409, detail="Duplicate messageId for this partner.")

    if destination_denied:
        audit_event(partner["partner_id"], "message.destination", "rejected",
                    "Destination is not enabled for this partner")
        raise HTTPException(status_code=403, detail="Destination is not authorized for this partner.")
    if message_type_denied:
        audit_event(partner["partner_id"], "message.type", "rejected",
                    "Message type is not allowed for this destination")
        raise HTTPException(status_code=403, detail="Message type is not authorized for this destination.")
    if rate_limited:
        audit_event(partner["partner_id"], "message.rate_limit", "rejected", "Per-minute partner request limit exceeded")
        raise HTTPException(status_code=429, detail="Partner request rate limit exceeded.")
    if daily_limited:
        audit_event(partner["partner_id"], "message.daily_quota", "rejected", "Daily partner message quota exceeded")
        raise HTTPException(status_code=429, detail="Partner daily message quota exceeded.")
    audit_event(partner["partner_id"],"message.accepted","success","IILP message accepted")
    return {
        "messageId": body.messageId,
        "partner_id": partner["partner_id"],
        "status": "accepted",
        "received_at": received_at,
    }


@app.post("/api/iilp/v1/delivery-jobs/{job_id}/retry", dependencies=[Depends(require_admin)])
def retry_delivery_job(job_id: int) -> dict[str, Any]:
    """Requeue a permanently failed job for an explicit operator retry."""
    current = iso_now()
    with connect_db() as conn:
        cursor = conn.execute(
            """UPDATE delivery_jobs
               SET status='pending', attempt_count=0, available_at=?, last_error=NULL,
                   lease_expires_at=NULL, lease_token=NULL, updated_at=?
               WHERE id=? AND status='failed'""",
            (current, current, job_id),
        )
        row = conn.execute(
            "SELECT id, partner_id, message_id, status, attempt_count FROM delivery_jobs WHERE id=?",
            (job_id,),
        ).fetchone()
    if cursor.rowcount != 1:
        raise HTTPException(status_code=409, detail="Only a failed delivery job can be retried.")
    audit_event(row["partner_id"], "delivery.operator_retry", "success",
                f"Operator requeued delivery job {job_id}")
    return dict(row)


@app.get("/api/iilp/v1/delivery-jobs", dependencies=[Depends(require_admin)])
def list_delivery_jobs(
    limit: int = Query(default=100, ge=1, le=500),
    job_status: str | None = Query(default=None, alias="status"),
) -> dict[str, list[dict[str, Any]]]:
    if job_status and job_status not in {"pending", "processing", "delivered", "failed"}:
        raise HTTPException(status_code=400, detail="Invalid delivery job status.")
    sql = """SELECT id, partner_id, message_id, status, attempt_count,
                    available_at, last_error, created_at, updated_at
             FROM delivery_jobs"""
    params: list[Any] = []
    if job_status:
        sql += " WHERE status=?"
        params.append(job_status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with connect_db() as conn:
        rows = conn.execute(sql, params).fetchall()
    return {"jobs": [dict(row) for row in rows]}


@app.get("/api/iilp/v1/partner/messages")
def get_partner_messages(
    limit: int = Query(default=50, ge=1, le=200),
    before_id: int | None = Query(default=None, ge=1),
    partner: dict[str, str] = Depends(authenticated_partner),
) -> dict[str, list[dict[str, Any]]]:
    sql = """SELECT id, message_id, destination, message_type, timestamp,
                    payload_json, received_at
             FROM messages WHERE partner_id = ?"""
    params: list[Any] = [partner["partner_id"]]
    if before_id is not None:
        sql += " AND id < ?"
        params.append(before_id)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with connect_db() as conn:
        rows = conn.execute(sql, params).fetchall()
    messages = []
    for row in rows:
        item = dict(row)
        item["payload"] = json.loads(item.pop("payload_json"))
        item["messageId"] = item.pop("message_id")
        item["messageType"] = item.pop("message_type")
        messages.append(item)
    return {"messages": messages}
