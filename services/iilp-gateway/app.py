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

import base64
import hashlib
import hmac
import json
import os
import secrets
import uuid
import time
import re
import ssl
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, model_validator
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from database import DATABASE_URL, INTEGRITY_ERRORS, IS_POSTGRES as DATABASE_IS_POSTGRES, connect_db as database_connect_db, increment_usage, init_db as database_init_db
from sentinel_client import emit_sentinel_event
from naming import IILPNameError, parse_iilp_name

APP_VERSION = "0.2.0"
GATEWAY_ID = os.getenv("IILP_GATEWAY_ID", "infilink-gateway").strip()
DB_PATH = os.getenv("IILP_DB_PATH", "iilp.sqlite3")
MAX_MESSAGE_BYTES = int(os.getenv("IILP_MAX_MESSAGE_BYTES", "98304"))
MAX_CLOCK_SKEW_SECONDS = int(os.getenv("IILP_MAX_CLOCK_SKEW_SECONDS", "300"))
ADMIN_KEY = os.getenv("IILP_ADMIN_KEY", "")
TOKEN_PEPPER = os.getenv("IILP_TOKEN_PEPPER", "")
DEFAULT_RATE_LIMIT = int(os.getenv("IILP_RATE_LIMIT_PER_MINUTE", "60"))
DEFAULT_DAILY_QUOTA = int(os.getenv("IILP_DAILY_MESSAGE_QUOTA", "10000"))

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="INFILINK IILP Gateway",
    version=APP_VERSION,
    description="Partner-authenticated message gateway for the IILP protocol.",
    lifespan=lifespan,
)


def connect_db():
    return database_connect_db(DB_PATH)


def init_db() -> None:
    database_init_db(DB_PATH)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat()


def audit_event(partner_id: str | None, event_type: str, outcome: str, detail: str) -> None:
    with connect_db() as conn:
        conn.execute("INSERT INTO audit_events(partner_id,event_type,outcome,detail,created_at) VALUES (?,?,?,?,?)",
                     (partner_id,event_type,outcome,detail[:240],iso_now()))
    emit_sentinel_event(event_type, outcome, partner_id)



def _registry_signing_material():
    """Load the Ed25519 private key from protected runtime configuration."""
    encoded = os.getenv("IILP_REGISTRY_SIGNING_PRIVATE_KEY", "").strip()
    key_id = os.getenv("IILP_REGISTRY_SIGNING_KEY_ID", "infilink-registry-ed25519-v1").strip()
    if not encoded or not re.fullmatch(r"[A-Za-z0-9._-]{3,96}", key_id):
        raise HTTPException(status_code=503, detail="IILP registry signing key is not configured.")
    try:
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) != 32:
            raise ValueError("Ed25519 private keys must contain exactly 32 bytes.")
        private_key = Ed25519PrivateKey.from_private_bytes(raw)
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    except Exception as exc:
        raise HTTPException(status_code=503, detail="IILP registry signing key configuration is invalid.") from exc
    return private_key, key_id, base64.b64encode(public_key).decode("ascii")


def _publish_signed_registry_record(conn, service_id: str, record_status: str,
                                   expires_in_days: int = 90) -> dict[str, Any]:
    """Create a canonical, versioned Ed25519 signature for a registry lifecycle transition."""
    private_key, key_id, public_key = _registry_signing_material()
    service = conn.execute(
        """SELECT service_id, logical_address, partner_id, service_name, service_type,
                  protocol_versions, status
           FROM iilp_services WHERE service_id=?""",
        (service_id,),
    ).fetchone()
    if service is None:
        raise HTTPException(status_code=404, detail="IILP service not found.")
    previous = conn.execute(
        "SELECT record_version FROM iilp_registry_records WHERE service_id=?", (service_id,)
    ).fetchone()
    version = int(previous["record_version"]) + 1 if previous else 1
    issued_at = iso_now()
    expires_at = (utc_now() + timedelta(days=expires_in_days)).isoformat()
    payload = {
        "record_version": version,
        "service_id": service["service_id"],
        "canonical_address": service["logical_address"],
        "partner_id": service["partner_id"],
        "service_name": service["service_name"],
        "service_type": service["service_type"],
        "protocol_versions": json.loads(service["protocol_versions"]),
        "status": record_status,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "key_id": key_id,
    }
    record_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    signature = base64.b64encode(private_key.sign(record_json.encode("utf-8"))).decode("ascii")
    conn.execute(
        """INSERT INTO iilp_registry_records
           (service_id,canonical_address,record_version,status,record_json,signature,
            key_id,public_key,issued_at,expires_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(service_id) DO UPDATE SET
             canonical_address=excluded.canonical_address,
             record_version=excluded.record_version,status=excluded.status,
             record_json=excluded.record_json,signature=excluded.signature,
             key_id=excluded.key_id,public_key=excluded.public_key,
             issued_at=excluded.issued_at,expires_at=excluded.expires_at,
             updated_at=excluded.updated_at""",
        (service_id, service["logical_address"], version, record_status, record_json,
         signature, key_id, public_key, issued_at, expires_at, issued_at),
    )
    return {"record": payload, "record_json": record_json, "signature": signature,
            "key_id": key_id, "public_key": public_key}


def _verify_signed_registry_record(row) -> dict[str, Any]:
    """Verify against the configured trust anchor and enforce expiry/status."""
    _private, configured_key_id, configured_public_key = _registry_signing_material()
    if row["key_id"] != configured_key_id or not hmac.compare_digest(
        row["public_key"], configured_public_key
    ):
        raise HTTPException(status_code=503, detail="Registry signing trust anchor mismatch.")
    try:
        public_bytes = base64.b64decode(row["public_key"], validate=True)
        signature_bytes = base64.b64decode(row["signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(
            signature_bytes, row["record_json"].encode("utf-8")
        )
        payload = json.loads(row["record_json"])
    except (InvalidSignature, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=503, detail="Registry record signature verification failed.") from exc
    if payload.get("status") != "active" or row["status"] != "active":
        raise HTTPException(status_code=404, detail="Active IILP registry record not found.")
    try:
        expires_at = datetime.fromisoformat(payload["expires_at"])
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Registry record expiry is invalid.") from exc
    if expires_at <= utc_now():
        raise HTTPException(status_code=404, detail="IILP registry record has expired.")
    return payload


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


class ServiceRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    logical_address: str = Field(min_length=10, max_length=512)
    service_name: str = Field(min_length=2, max_length=120)
    service_type: str = Field(pattern=r"^[a-z][a-z0-9.-]{1,63}$")
    protocol_versions: list[str] = Field(min_length=1, max_length=10)


class ServiceRouteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service_id: str = Field(pattern=r"^svc_[A-Za-z0-9_-]{12,}$")
    target_gateway_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
    destination_key: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")


class RoutingPlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    logical_address: str = Field(min_length=10, max_length=512)
    message_type: str = Field(min_length=1, max_length=96, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")


class FederationPeerCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    gateway_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
    display_name: str = Field(min_length=2, max_length=120)

class InfilinkAlertWebhookEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event: str = Field(pattern=r"^(firing|resolved)$")
    alert_code: str = Field(pattern=r"^[a-z][a-z0-9_]{1,95}$")
    severity: str = Field(pattern=r"^(critical|warning|info)$")
    message: str = Field(min_length=1, max_length=1000)
    transition_version: int = Field(ge=1)
    occurred_at: str = Field(min_length=10, max_length=64)


def authenticated_gateway_peer(authorization: str | None = Header(default=None)) -> dict[str, str]:
    raw_token = bearer_value(authorization)
    digest = token_digest(raw_token)
    with connect_db() as conn:
        row = conn.execute(
            "SELECT gateway_id, display_name, status FROM federation_peers WHERE token_hash=?",
            (digest,),
        ).fetchone()
    if row is None or row["status"] != "active":
        raise HTTPException(status_code=401, detail="Invalid, pending, or revoked gateway credential.")
    result = dict(row)
    result["_token"] = raw_token
    return result


def verify_gateway_signature(peer, raw, timestamp_header, nonce, signature):
    if not timestamp_header or not nonce or not signature:
        raise HTTPException(status_code=401, detail="IILP gateway signature headers are required.")
    if len(nonce) < 16 or len(nonce) > 128 or not all(c.isalnum() or c in "-_." for c in nonce):
        raise HTTPException(status_code=400, detail="Invalid IILP gateway nonce.")
    try:
        request_timestamp = int(timestamp_header)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Invalid IILP gateway timestamp.")
    if abs(int(time.time()) - request_timestamp) > MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="IILP gateway signature timestamp is outside the allowed window.")
    canonical = timestamp_header.encode() + b"\n" + nonce.encode() + b"\n" + raw
    expected = hmac.new(peer["_token"].encode(), canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature.lower()):
        raise HTTPException(status_code=401, detail="Invalid IILP gateway signature.")
    try:
        with connect_db() as conn:
            conn.execute(
                "INSERT INTO federation_nonces(gateway_id, nonce, request_timestamp, created_at) VALUES (?, ?, ?, ?)",
                (peer["gateway_id"], nonce, request_timestamp, iso_now()),
            )
            conn.execute("DELETE FROM federation_nonces WHERE request_timestamp < ?",
                         (int(time.time()) - MAX_CLOCK_SKEW_SECONDS * 2,))
            conn.execute(
                "UPDATE federation_peers SET last_seen_at=? WHERE gateway_id=? AND status='active'",
                (iso_now(), peer["gateway_id"]),
            )
    except INTEGRITY_ERRORS:
        raise HTTPException(status_code=409, detail="IILP gateway nonce has already been used.")


class MessageEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    messageId: str = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    source: str | None = Field(default=None, max_length=128)
    destination: str | None = Field(default=None, min_length=1, max_length=128)
    logicalAddress: str | None = Field(default=None, min_length=10, max_length=512)
    messageType: str = Field(min_length=1, max_length=128)
    timestamp: datetime
    payload: dict[str, Any]

    @model_validator(mode="after")
    def require_destination_or_logical_address(self):
        has_destination = bool(self.destination)
        has_logical_address = bool(self.logicalAddress)
        if has_destination == has_logical_address:
            raise ValueError("provide exactly one of destination or logicalAddress")
        return self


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


def federation_certificate_status() -> dict[str, Any]:
    """Inspect the configured outbound mTLS client certificate without exposing its path."""
    cert_file = os.getenv("IILP_FEDERATION_CLIENT_CERT_FILE", "").strip()
    if not cert_file:
        return {"status": "not_configured", "days_remaining": None}
    if not os.path.isfile(cert_file):
        return {"status": "unavailable", "days_remaining": None}
    try:
        decoded = ssl._ssl._test_decode_cert(cert_file)
        expiry = ssl.cert_time_to_seconds(decoded["notAfter"])
        remaining = int((expiry - time.time()) // 86400)
    except (OSError, KeyError, ValueError, ssl.SSLError):
        return {"status": "invalid", "days_remaining": None}
    if remaining < 0:
        state = "expired"
    elif remaining <= int(os.getenv("IILP_ALERT_CERT_CRITICAL_DAYS", "7")):
        state = "critical"
    elif remaining <= int(os.getenv("IILP_ALERT_CERT_WARNING_DAYS", "30")):
        state = "expiring"
    else:
        state = "valid"
    return {"status": state, "days_remaining": remaining}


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
        peer_rows = conn.execute(
            "SELECT status, COUNT(*) AS count FROM federation_peers GROUP BY status"
        ).fetchall()
        active_peer_rows = conn.execute(
            "SELECT gateway_id, last_seen_at, last_probe_at, last_probe_status, last_probe_latency_ms FROM federation_peers WHERE status='active'"
        ).fetchall()
        inbox_recent = conn.execute(
            "SELECT COUNT(*) AS count FROM federation_inbox WHERE received_at>=?",
            (recent_cutoff,),
        ).fetchone()["count"]
        active_federated_routes = conn.execute(
            "SELECT COUNT(*) AS count FROM iilp_service_routes WHERE status='active' AND target_gateway_id IS NOT NULL"
        ).fetchone()["count"]
        unavailable_federated_routes = conn.execute(
            """SELECT COUNT(*) AS count
               FROM iilp_service_routes r
               LEFT JOIN federation_peers p ON p.gateway_id=r.target_gateway_id
               WHERE r.status='active' AND r.target_gateway_id IS NOT NULL
                 AND (p.gateway_id IS NULL OR p.status<>'active')"""
        ).fetchone()["count"]
        federated_jobs = conn.execute(
            """SELECT j.status, COUNT(*) AS count
               FROM delivery_jobs j JOIN messages m
                 ON m.partner_id=j.partner_id AND m.message_id=j.message_id
               WHERE m.route_kind='federated' GROUP BY j.status"""
        ).fetchall()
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
    peer_stale_seconds = max(30, int(os.getenv("IILP_ALERT_PEER_STALE_SECONDS", "300")))
    peer_stale_cutoff = (now - timedelta(seconds=peer_stale_seconds)).isoformat()
    peer_liveness = {"healthy": 0, "stale": 0, "unknown": 0}
    stale_peer_ids = []
    peer_probe_metrics = {"healthy": 0, "unhealthy": 0, "unknown": 0}
    unhealthy_probe_ids = []
    for peer_row in active_peer_rows:
        last_seen = peer_row["last_seen_at"]
        if not last_seen:
            peer_liveness["unknown"] += 1
        elif last_seen < peer_stale_cutoff:
            peer_liveness["stale"] += 1
            stale_peer_ids.append(peer_row["gateway_id"])
        else:
            peer_liveness["healthy"] += 1
        probe_status = peer_row["last_probe_status"]
        if not peer_row["last_probe_at"] or not probe_status:
            peer_probe_metrics["unknown"] += 1
        elif probe_status == "healthy":
            peer_probe_metrics["healthy"] += 1
        else:
            peer_probe_metrics["unhealthy"] += 1
            unhealthy_probe_ids.append(peer_row["gateway_id"])
    if stale_peer_ids:
        alerts.append({
            "code": "federation_peer_stale",
            "severity": "warning",
            "message": "An active federation peer has not made an authenticated request within the liveness window.",
            "observed_count": len(stale_peer_ids),
            "stale_after_seconds": peer_stale_seconds,
        })

    if unhealthy_probe_ids:
        alerts.append({
            "code": "federation_peer_probe_unhealthy",
            "severity": "critical",
            "message": "An active federation peer failed its latest authenticated outbound health probe.",
            "observed_count": len(unhealthy_probe_ids),
        })

    certificate = federation_certificate_status()
    certificate_severity = "critical" if certificate["status"] in {"expired", "critical", "invalid", "unavailable"} else "warning"
    if certificate["status"] in {"expired", "critical", "invalid", "unavailable", "expiring"}:
        alerts.append({
            "code": "federation_client_certificate_unhealthy",
            "severity": certificate_severity,
            "message": "The configured outbound federation client certificate is expired, invalid, unavailable, or approaching expiry.",
            "certificate_status": certificate["status"],
            "days_remaining": certificate["days_remaining"],
        })

    if unavailable_federated_routes:
        alerts.append({
            "code": "federation_route_peer_unavailable",
            "severity": "critical",
            "message": "An active federated service route targets a peer that is not active.",
            "observed_count": int(unavailable_federated_routes),
        })

    peer_counts = {name: 0 for name in ("pending", "active", "revoked")}
    peer_counts.update({row["status"]: int(row["count"]) for row in peer_rows})
    federated_queue = {name: 0 for name in ("pending", "processing", "delivered", "failed")}
    federated_queue.update({row["status"]: int(row["count"]) for row in federated_jobs})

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
        "federation": {
            "peers": peer_counts,
            "peer_liveness": peer_liveness,
            "peer_probes": peer_probe_metrics,
            "peer_stale_after_seconds": peer_stale_seconds,
            "client_certificate": certificate,
            "inbox_received_24h": int(inbox_recent),
            "active_routes": int(active_federated_routes),
            "routes_with_unavailable_peers": int(unavailable_federated_routes),
            "queue": federated_queue,
        },
        "alerts": alerts,
    }


@app.post("/api/iilp/v1/webhooks/alerts", status_code=202)
async def receive_infilink_alert_webhook(
    request: Request,
    idempotency_key: str = Header(alias="Idempotency-Key", min_length=16, max_length=128),
    timestamp: str = Header(alias="X-INFILINK-Timestamp", min_length=1, max_length=16),
    nonce: str = Header(alias="X-INFILINK-Nonce", min_length=16, max_length=128),
    signature: str = Header(alias="X-INFILINK-Signature", min_length=64, max_length=64),
) -> dict[str, Any]:
    """Accept a signed IILP alert event once; duplicates are acknowledged idempotently."""
    secret = os.getenv("IILP_ALERT_RECEIVER_SECRET", "")
    if len(secret) < 32:
        raise HTTPException(status_code=503, detail="INFILINK alert receiver is not configured securely.")
    try:
        sent_at = int(timestamp)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid webhook timestamp.")
    if abs(int(time.time()) - sent_at) > MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="Webhook timestamp is outside the allowed window.")
    if not all(char.isalnum() or char in "-_." for char in nonce):
        raise HTTPException(status_code=400, detail="Invalid webhook nonce.")
    raw = await request.body()
    if len(raw) > 16_384:
        raise HTTPException(status_code=413, detail="Webhook payload is too large.")
    canonical = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + idempotency_key.encode() + b"\n" + raw
    expected = hmac.new(secret.encode(), canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature.lower()):
        raise HTTPException(status_code=401, detail="Invalid webhook signature.")
    try:
        payload = InfilinkAlertWebhookEvent.model_validate_json(raw)
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid INFILINK alert event payload.")
    payload_json = json.dumps(payload.model_dump(), separators=(",", ":"), sort_keys=True)
    payload_hash = hashlib.sha256(raw).hexdigest()
    received_at = iso_now()
    with connect_db() as conn:
        existing = conn.execute(
            "SELECT payload_hash FROM alert_webhook_receipts WHERE idempotency_key=?",
            (idempotency_key,),
        ).fetchone()
        if existing is not None:
            if not hmac.compare_digest(existing["payload_hash"], payload_hash):
                raise HTTPException(status_code=409, detail="Idempotency key was already used for a different event.")
            return {"status": "duplicate", "idempotency_key": idempotency_key}
        try:
            conn.execute(
                """INSERT INTO alert_webhook_receipts
                   (idempotency_key, nonce, payload_hash, payload_json, received_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (idempotency_key, nonce, payload_hash, payload_json, received_at),
            )
        except INTEGRITY_ERRORS:
            raise HTTPException(status_code=409, detail="Webhook nonce has already been used.")
    return {"status": "accepted", "idempotency_key": idempotency_key}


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


def validate_logical_address(address: str) -> str:
    """Validate and canonicalize IILP v1 names while retaining legacy address compatibility."""
    if not isinstance(address, str) or address != address.strip() or "\\" in address or any(ord(ch) < 33 for ch in address):
        raise HTTPException(status_code=422, detail="Invalid IILP logical address.")
    # New global/country namespace. This parser enforces the iilp://infilink/
    # authority, ISO country suffixes, reserved labels and canonical lowercase.
    if address.lower().startswith("iilp://infilink/"):
        try:
            return parse_iilp_name(address).canonical
        except IILPNameError as exc:
            raise HTTPException(status_code=422, detail="Invalid IILP v1 logical name.") from exc

    # Legacy logical service addresses remain accepted during the v1 migration.
    match = re.fullmatch(
        r"iilp://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)/([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:/([A-Za-z0-9._~%-]+(?:/[A-Za-z0-9._~%-]+)*))?",
        address,
    )
    if not match or any(segment in {".", ".."} for segment in (match.group(3) or "").split("/")):
        raise HTTPException(status_code=422, detail="Invalid IILP logical address.")
    if "%" in (match.group(3) or ""):
        path = match.group(3) or ""
        if re.search(r"%(?![0-9A-Fa-f]{2})", path):
            raise HTTPException(status_code=422, detail="Invalid percent-encoding in IILP address.")
    return address

@app.post("/api/iilp/v1/partner/services", status_code=201)
async def register_service(
    request: Request,
    partner: dict[str, str] = Depends(authenticated_partner),
    x_iilp_timestamp: str | None = Header(default=None),
    x_iilp_nonce: str | None = Header(default=None),
    x_iilp_signature: str | None = Header(default=None),
) -> dict[str, Any]:
    """Register a partner-owned logical service; activation requires operator verification."""
    raw = await request.body()
    if len(raw) > 16384:
        raise HTTPException(status_code=413, detail="Service registration exceeds configured size limit.")
    verify_partner_signature(partner, raw, x_iilp_timestamp, x_iilp_nonce, x_iilp_signature)
    try:
        body = ServiceRegistration.model_validate_json(raw)
    except Exception as exc:
        raise HTTPException(status_code=422, detail="Invalid IILP service registration.") from exc
    address = validate_logical_address(body.logical_address)
    versions = sorted(set(body.protocol_versions))
    if len(versions) != len(body.protocol_versions) or any(
        not re.fullmatch(r"[1-9][0-9]*\.[0-9]+", version) for version in versions
    ):
        raise HTTPException(status_code=422, detail="Protocol versions must be unique numeric major.minor values.")
    now = iso_now()
    service_id = "svc_" + secrets.token_urlsafe(18)
    try:
        with connect_db() as conn:
            conn.execute(
                """INSERT INTO iilp_services
                   (service_id, logical_address, partner_id, service_name, service_type,
                    protocol_versions, status, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)""",
                (service_id, address, partner["partner_id"], body.service_name,
                 body.service_type, json.dumps(versions), now, now),
            )
    except INTEGRITY_ERRORS:
        raise HTTPException(status_code=409, detail="IILP logical address is already registered.")
    audit_event(partner["partner_id"], "service.registered", "pending",
                f"Service {service_id} registered for operator verification")
    return {"service_id": service_id, "logical_address": address,
            "partner_id": partner["partner_id"], "service_name": body.service_name,
            "service_type": body.service_type, "protocol_versions": versions,
            "status": "pending", "created_at": now,
            "notice": "Service is not discoverable until ownership and endpoint control are verified by an operator."}


@app.get("/api/iilp/v1/registry/resolve")
def resolve_service(
    address: str = Query(min_length=10, max_length=512),
    partner: dict[str, str] = Depends(authenticated_partner),
) -> dict[str, Any]:
    """Resolve active services; new global/country names require a valid signed record."""
    address = validate_logical_address(address)
    with connect_db() as conn:
        row = conn.execute(
            """SELECT service_id, logical_address, partner_id, service_name, service_type,
                      protocol_versions, verified_at, status
               FROM iilp_services WHERE logical_address=? AND status='active'""",
            (address,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Active IILP service not found.")
        signed = None
        verified_record = None
        if address.startswith("iilp://infilink/"):
            signed = conn.execute(
                """SELECT record_json,signature,key_id,public_key,status,expires_at
                   FROM iilp_registry_records WHERE service_id=?""",
                (row["service_id"],),
            ).fetchone()
            if signed is None:
                raise HTTPException(status_code=404, detail="Signed IILP registry record not found.")
            verified_record = _verify_signed_registry_record(signed)
    result = {**dict(row), "protocol_versions": json.loads(row["protocol_versions"]),
              "status": "active", "resolved_for": partner["partner_id"]}
    if signed is not None:
        result["signed_registry_record"] = {
            "record": verified_record, "signature": signed["signature"],
            "key_id": signed["key_id"], "public_key": signed["public_key"],
            "algorithm": "Ed25519",
        }
    return result

@app.get("/api/iilp/v1/registry/services", dependencies=[Depends(require_admin)])
def list_registered_services(
    service_status: str | None = Query(default=None, alias="status", pattern=r"^(pending|active|suspended|retired)$"),
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, list[dict[str, Any]]]:
    sql = """SELECT service_id, logical_address, partner_id, service_name, service_type,
                    protocol_versions, status, created_at, updated_at, verified_at, verified_by
             FROM iilp_services"""
    params: list[Any] = []
    if service_status:
        sql += " WHERE status=?"
        params.append(service_status)
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with connect_db() as conn:
        rows = conn.execute(sql, params).fetchall()
    return {"services": [{**dict(row), "protocol_versions": json.loads(row["protocol_versions"])}
                         for row in rows]}


class RegistryRenewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expires_in_days: int = Field(default=90, ge=1, le=365)


@app.post("/api/iilp/v1/registry/services/{service_id}/renew", dependencies=[Depends(require_admin)])
def renew_registry_record(service_id: str, body: RegistryRenewRequest) -> dict[str, Any]:
    """Renew an active global/country name with a new signed version."""
    with connect_db() as conn:
        service = conn.execute(
            "SELECT logical_address,status FROM iilp_services WHERE service_id=?", (service_id,)
        ).fetchone()
        if service is None:
            raise HTTPException(status_code=404, detail="IILP service not found.")
        if service["status"] != "active" or not service["logical_address"].startswith("iilp://infilink/"):
            raise HTTPException(status_code=409, detail="Only active v1 namespace services can be renewed.")
        signed = _publish_signed_registry_record(conn, service_id, "active", body.expires_in_days)
    audit_event(None, "registry.record.renewed", "success", f"Registry record renewed for {service_id}")
    return {"service_id": service_id, **signed, "expires_in_days": body.expires_in_days}


@app.get("/api/iilp/v1/registry/keys")
def registry_public_key() -> dict[str, str]:
    """Publish the registry verification key; clients must pin this trust anchor."""
    _private, key_id, public_key = _registry_signing_material()
    return {"key_id": key_id, "algorithm": "Ed25519", "public_key": public_key}


@app.post("/api/iilp/v1/registry/services/{service_id}/revoke",
          dependencies=[Depends(require_admin)])
def revoke_registry_record(service_id: str) -> dict[str, str]:
    """Revoke a registered name and sign a revocation tombstone."""
    return change_service_status(service_id, "retire")


@app.post("/api/iilp/v1/registry/services/{service_id}/{action}", dependencies=[Depends(require_admin)])
def change_service_status(service_id: str, action: str) -> dict[str, str]:
    """Operator-controlled activation, suspension or retirement with audit trail."""
    transitions = {"activate": "active", "suspend": "suspended", "retire": "retired", "revoke": "retired"}
    if action not in transitions:
        raise HTTPException(status_code=404, detail="Unknown service registry action.")
    new_status = transitions[action]
    now = iso_now()
    with connect_db() as conn:
        row = conn.execute(
            "SELECT partner_id, status FROM iilp_services WHERE service_id=?", (service_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="IILP service not found.")
        if row["status"] in {"retired"} or (row["status"] == "suspended" and action == "activate"):
            raise HTTPException(status_code=409, detail="Service status transition is not permitted.")
        conn.execute(
            """UPDATE iilp_services SET status=?, updated_at=?,
                 verified_at=CASE WHEN ?='active' THEN ? ELSE verified_at END,
                 verified_by=CASE WHEN ?='active' THEN 'operator' ELSE verified_by END
               WHERE service_id=?""",
            (new_status, now, new_status, now, new_status, service_id),
        )
        address_row = conn.execute(
            "SELECT logical_address FROM iilp_services WHERE service_id=?", (service_id,)
        ).fetchone()
        if address_row and address_row["logical_address"].startswith("iilp://infilink/"):
            _publish_signed_registry_record(
                conn, service_id,
                "active" if new_status == "active" else ("revoked" if new_status == "retired" else "suspended")
            )

    audit_event(row["partner_id"], f"service.{action}", "success", f"Service {service_id} status set to {new_status}")
    return {"service_id": service_id, "status": new_status}



@app.post("/api/iilp/v1/registry/routes", dependencies=[Depends(require_admin)], status_code=201)
def configure_service_route(body: ServiceRouteCreate) -> dict[str, Any]:
    """Create or replace a pending logical-service route; activation is separate."""
    now = iso_now()
    with connect_db() as conn:
        service = conn.execute(
            "SELECT status FROM iilp_services WHERE service_id=?", (body.service_id,)
        ).fetchone()
        if service is None:
            raise HTTPException(status_code=404, detail="IILP service not found.")
        if service["status"] != "active":
            raise HTTPException(status_code=409, detail="Only active services can receive route bindings.")
        if body.target_gateway_id is not None:
            peer = conn.execute(
                "SELECT status FROM federation_peers WHERE gateway_id=?", (body.target_gateway_id,)
            ).fetchone()
            if peer is None or peer["status"] != "active":
                raise HTTPException(status_code=409, detail="Target gateway must be an active federation peer.")
        conn.execute(
            """INSERT INTO iilp_service_routes
               (service_id,target_gateway_id,destination_key,status,created_at,updated_at)
               VALUES (?,?,?,'pending',?,?)
               ON CONFLICT(service_id) DO UPDATE SET target_gateway_id=excluded.target_gateway_id,
                 destination_key=excluded.destination_key,status='pending',updated_at=excluded.updated_at,
                 activated_at=NULL,activated_by=NULL""",
            (body.service_id, body.target_gateway_id, body.destination_key, now, now),
        )
    audit_event(None, "service.route.configured", "pending",
                f"Route binding configured for service {body.service_id}")
    return {"service_id": body.service_id, "target_gateway_id": body.target_gateway_id,
            "destination_key": body.destination_key, "status": "pending"}


@app.get("/api/iilp/v1/registry/routes", dependencies=[Depends(require_admin)])
def list_service_routes(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, list[dict[str, Any]]]:
    with connect_db() as conn:
        rows = conn.execute(
            """SELECT r.service_id,s.logical_address,r.target_gateway_id,r.destination_key,
                      r.status,r.created_at,r.updated_at,r.activated_at,r.activated_by
               FROM iilp_service_routes r JOIN iilp_services s ON s.service_id=r.service_id
               ORDER BY r.updated_at DESC LIMIT ?""", (limit,)
        ).fetchall()
    return {"routes": [dict(row) for row in rows]}


@app.post("/api/iilp/v1/registry/routes/{service_id}/{action}", dependencies=[Depends(require_admin)])
def change_service_route_status(service_id: str, action: str) -> dict[str, str]:
    if action not in {"activate", "suspend"}:
        raise HTTPException(status_code=404, detail="Unknown service route action.")
    now = iso_now()
    with connect_db() as conn:
        row = conn.execute(
            """SELECT r.status,r.target_gateway_id,s.status AS service_status
               FROM iilp_service_routes r JOIN iilp_services s ON s.service_id=r.service_id
               WHERE r.service_id=?""", (service_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="IILP service route not found.")
        if action == "activate":
            if row["service_status"] != "active":
                raise HTTPException(status_code=409, detail="Service must remain active before route activation.")
            if row["target_gateway_id"] is not None:
                peer = conn.execute("SELECT status FROM federation_peers WHERE gateway_id=?",
                                    (row["target_gateway_id"],)).fetchone()
                if peer is None or peer["status"] != "active":
                    raise HTTPException(status_code=409, detail="Target federation peer is not active.")
            conn.execute(
                "UPDATE iilp_service_routes SET status='active',updated_at=?,activated_at=?,activated_by='operator' WHERE service_id=?",
                (now, now, service_id),
            )
        else:
            conn.execute("UPDATE iilp_service_routes SET status='suspended',updated_at=? WHERE service_id=?",
                         (now, service_id))
    audit_event(None, f"service.route.{action}", "success", f"Route for service {service_id} set to {action}d")
    return {"service_id": service_id, "status": "active" if action == "activate" else "suspended"}


@app.post("/api/iilp/v1/routing/plan")
def create_routing_plan(body: RoutingPlanRequest,
                        partner: dict[str, str] = Depends(authenticated_partner)) -> dict[str, Any]:
    """Resolve an active logical service and enforce the sender's route policy."""
    address = validate_logical_address(body.logical_address)
    with connect_db() as conn:
        row = conn.execute(
            """SELECT s.service_id,s.logical_address,s.partner_id,s.service_name,s.service_type,
                      r.target_gateway_id,r.destination_key,r.status AS route_status
               FROM iilp_services s JOIN iilp_service_routes r ON r.service_id=s.service_id
               WHERE s.logical_address=? AND s.status='active'""", (address,)
        ).fetchone()
        if row is None or row["route_status"] != "active":
            raise HTTPException(status_code=404, detail="No active route exists for this IILP service.")
        if row["target_gateway_id"] is not None:
            peer = conn.execute("SELECT status FROM federation_peers WHERE gateway_id=?",
                                (row["target_gateway_id"],)).fetchone()
            if peer is None or peer["status"] != "active":
                raise HTTPException(status_code=503, detail="The routed federation peer is not active.")
        policy = conn.execute(
            "SELECT allowed_message_types FROM partner_destinations WHERE partner_id=? AND destination_key=? AND enabled=1",
            (partner["partner_id"], row["destination_key"]),
        ).fetchone()
    if policy is None:
        audit_event(partner["partner_id"], "routing.plan", "denied", "No partner route authorization")
        raise HTTPException(status_code=403, detail="Partner is not authorized for this service route.")
    allowed = json.loads(policy["allowed_message_types"])
    if "*" not in allowed and body.message_type not in allowed:
        audit_event(partner["partner_id"], "routing.plan", "denied", "Message type not allowed for service route")
        raise HTTPException(status_code=403, detail="Message type is not authorized for this service route.")
    route_kind = "federated" if row["target_gateway_id"] else "local"
    audit_event(partner["partner_id"], "routing.plan", "success",
                f"Authorized {route_kind} route for service {row['service_id']}")
    return {"service_id": row["service_id"], "logical_address": row["logical_address"],
            "service_name": row["service_name"], "route_kind": route_kind,
            "target_gateway_id": row["target_gateway_id"], "destination_key": row["destination_key"],
            "message_type": body.message_type, "status": "authorized"}


@app.post("/api/iilp/v1/federation/peers", dependencies=[Depends(require_admin)], status_code=201)
def register_federation_peer(body: FederationPeerCreate) -> dict[str, Any]:
    """Issue a one-time peer credential; the peer remains pending until approved."""
    if body.gateway_id == GATEWAY_ID:
        raise HTTPException(status_code=422, detail="A gateway cannot register itself as a federation peer.")
    token = secrets.token_urlsafe(48)
    now = iso_now()
    try:
        with connect_db() as conn:
            conn.execute(
                """INSERT INTO federation_peers
                   (gateway_id, display_name, token_hash, status, created_at, updated_at)
                   VALUES (?, ?, ?, 'pending', ?, ?)""",
                (body.gateway_id, body.display_name, token_digest(token), now, now),
            )
    except INTEGRITY_ERRORS:
        raise HTTPException(status_code=409, detail="Federation gateway ID already exists.")
    audit_event(None, "federation.peer.registered", "pending", f"Gateway {body.gateway_id} registered")
    return {"gateway_id": body.gateway_id, "display_name": body.display_name,
            "status": "pending", "api_token": token,
            "warning": "Save this credential securely; it cannot be retrieved again."}


@app.get("/api/iilp/v1/federation/peers", dependencies=[Depends(require_admin)])
def list_federation_peers() -> dict[str, list[dict[str, Any]]]:
    with connect_db() as conn:
        rows = conn.execute(
            """SELECT gateway_id, display_name, status, created_at, updated_at,
                      activated_at, revoked_at FROM federation_peers ORDER BY created_at DESC"""
        ).fetchall()
    return {"peers": [dict(row) for row in rows]}


@app.post("/api/iilp/v1/federation/peers/{gateway_id}/{action}", dependencies=[Depends(require_admin)])
def change_federation_peer_status(gateway_id: str, action: str) -> dict[str, str]:
    if action not in {"activate", "revoke"}:
        raise HTTPException(status_code=404, detail="Unknown federation peer action.")
    now = iso_now()
    with connect_db() as conn:
        row = conn.execute("SELECT status FROM federation_peers WHERE gateway_id=?", (gateway_id,)).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Federation peer not found.")
        if row["status"] == "revoked":
            raise HTTPException(status_code=409, detail="Revoked federation peers cannot be reactivated.")
        if action == "activate":
            conn.execute("UPDATE federation_peers SET status='active', updated_at=?, activated_at=? WHERE gateway_id=?",
                         (now, now, gateway_id))
            new_status = "active"
        else:
            conn.execute("UPDATE federation_peers SET status='revoked', updated_at=?, revoked_at=? WHERE gateway_id=?",
                         (now, now, gateway_id))
            new_status = "revoked"
    audit_event(None, f"federation.peer.{action}", "success", f"Gateway {gateway_id} status set to {new_status}")
    return {"gateway_id": gateway_id, "status": new_status}


@app.post("/api/iilp/v1/federation/handshake")
async def federation_handshake(
    request: Request,
    peer: dict[str, str] = Depends(authenticated_gateway_peer),
    x_iilp_timestamp: str | None = Header(default=None),
    x_iilp_nonce: str | None = Header(default=None),
    x_iilp_signature: str | None = Header(default=None),
) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > 4096:
        raise HTTPException(status_code=413, detail="Federation handshake exceeds size limit.")
    try:
        verify_gateway_signature(peer, raw, x_iilp_timestamp, x_iilp_nonce, x_iilp_signature)
        body = json.loads(raw or b"{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=422, detail="Invalid federation handshake body.") from exc
    except HTTPException as exc:
        audit_event(None, "federation.handshake", "rejected", exc.detail)
        raise
    if not isinstance(body, dict) or set(body) - {"protocol_version", "gateway_id"}:
        raise HTTPException(status_code=422, detail="Invalid federation handshake fields.")
    if body.get("protocol_version") != "1.0" or body.get("gateway_id") != peer["gateway_id"]:
        raise HTTPException(status_code=422, detail="Federation identity or protocol version mismatch.")
    audit_event(None, "federation.handshake", "success", f"Authenticated gateway {peer['gateway_id']}")
    return {"status": "authenticated", "gateway_id": GATEWAY_ID,
            "peer_gateway_id": peer["gateway_id"], "protocol_version": "1.0",
            "capabilities": ["signed-handshake", "nonce-replay-protection", "peer-revocation", "authenticated-peer-liveness"]}


@app.post("/api/iilp/v1/federation/messages", status_code=202)
async def receive_federated_message(
    request: Request,
    peer: dict[str, str] = Depends(authenticated_gateway_peer),
    x_iilp_timestamp: str | None = Header(default=None),
    x_iilp_nonce: str | None = Header(default=None),
    x_iilp_signature: str | None = Header(default=None),
) -> dict[str, Any]:
    """Accept one authenticated message from a trusted gateway, idempotently."""
    raw = await request.body()
    if len(raw) > MAX_MESSAGE_BYTES:
        raise HTTPException(status_code=413, detail="Federated message exceeds configured size limit.")
    try:
        verify_gateway_signature(peer, raw, x_iilp_timestamp, x_iilp_nonce, x_iilp_signature)
        body = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=422, detail="Invalid federated message JSON.") from exc
    except HTTPException as exc:
        audit_event(None, "federation.message", "rejected", exc.detail)
        raise
    required = {"source_gateway_id", "partner_id", "messageId", "messageType", "timestamp", "payload"}
    if not isinstance(body, dict) or not required <= set(body) or set(body) - (required | {"logicalAddress"}):
        raise HTTPException(status_code=422, detail="Federated message fields do not match the protocol.")
    if body["source_gateway_id"] != peer["gateway_id"] or body["source_gateway_id"] == GATEWAY_ID:
        raise HTTPException(status_code=403, detail="Federated message source identity mismatch.")
    if not isinstance(body["partner_id"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,63}", body["partner_id"]):
        raise HTTPException(status_code=422, detail="Invalid federated partner identity.")
    if not isinstance(body["messageId"], str) or not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", body["messageId"]):
        raise HTTPException(status_code=422, detail="Invalid federated message identifier.")
    if not isinstance(body["messageType"], str) or not 1 <= len(body["messageType"]) <= 128:
        raise HTTPException(status_code=422, detail="Invalid federated message type.")
    if not isinstance(body["payload"], dict):
        raise HTTPException(status_code=422, detail="Federated payload must be a JSON object.")
    try:
        timestamp = datetime.fromisoformat(body["timestamp"].replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=422, detail="Invalid federated message timestamp.") from exc
    if timestamp.tzinfo is None or abs((utc_now() - timestamp.astimezone(timezone.utc)).total_seconds()) > MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(status_code=422, detail="Federated message timestamp is outside the allowed clock window.")
    received_at = iso_now()
    payload_json = json.dumps(body["payload"], separators=(",", ":"), sort_keys=True)
    try:
        with connect_db() as conn:
            conn.execute(
                """INSERT INTO federation_inbox
                   (id, source_gateway_id, message_id, partner_id, message_type,
                    message_timestamp, payload_json, received_at, logical_address)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (uuid.uuid4().hex, peer["gateway_id"], body["messageId"], body["partner_id"],
                 body["messageType"], timestamp.astimezone(timezone.utc).isoformat(), payload_json, received_at, body.get("logicalAddress")),
            )
    except INTEGRITY_ERRORS:
        with connect_db() as conn:
            existing = conn.execute(
                "SELECT partner_id, message_type, message_timestamp, payload_json FROM federation_inbox WHERE source_gateway_id=? AND message_id=?",
                (peer["gateway_id"], body["messageId"]),
            ).fetchone()
        if existing is None or existing["partner_id"] != body["partner_id"] or existing["message_type"] != body["messageType"] or existing["message_timestamp"] != timestamp.astimezone(timezone.utc).isoformat() or existing["payload_json"] != payload_json:
            raise HTTPException(status_code=409, detail="Federated message ID conflicts with an earlier message.")
        return {"messageId": body["messageId"], "status": "accepted", "duplicate": True}
    audit_event(None, "federation.message", "accepted", f"Message {body['messageId']} from {peer['gateway_id']}")
    return {"messageId": body["messageId"], "status": "accepted", "duplicate": False, "received_at": received_at}


@app.get("/api/iilp/v1/federation/messages", dependencies=[Depends(require_admin)])
def list_federated_messages(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
    """Operator inspection of federated inbox metadata and payloads."""
    with connect_db() as conn:
        rows = conn.execute(
            """SELECT id, source_gateway_id, message_id, partner_id, message_type,
                      message_timestamp, payload_json, received_at, logical_address
               FROM federation_inbox ORDER BY received_at DESC LIMIT ?""", (limit,)
        ).fetchall()
    return {"messages": [{**{k: row[k] for k in ("id", "source_gateway_id", "message_id", "partner_id", "message_type", "message_timestamp", "received_at", "logical_address")}, "payload": json.loads(row["payload_json"])} for row in rows]}


@app.post("/api/iilp/v1/partner/messages", status_code=201)
async def submit_message(
    request: Request,
    partner: dict[str, str] = Depends(authenticated_partner),
    x_iilp_timestamp: str | None = Header(default=None),
    x_iilp_nonce: str | None = Header(default=None),
    x_iilp_signature: str | None = Header(default=None),
) -> dict[str, Any]:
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
    resolved_destination = body.destination
    route_kind = "local"
    try:
        with connect_db() as conn:
            # Lock policy changes out until the authorization decision and enqueue
            # commit together. SQLite needs an immediate writer transaction;
            # PostgreSQL uses a row-level share lock.
            if not DATABASE_IS_POSTGRES:
                conn.execute("BEGIN IMMEDIATE")
            policy_destination = body.destination
            if body.logicalAddress:
                logical_address = validate_logical_address(body.logicalAddress)
                route = conn.execute(
                    """SELECT s.service_id,r.destination_key,r.target_gateway_id,r.status AS route_status
                       FROM iilp_services s JOIN iilp_service_routes r ON r.service_id=s.service_id
                       WHERE s.logical_address=? AND s.status='active'""", (logical_address,)
                ).fetchone()
                if route is None or route["route_status"] != "active":
                    destination_denied = True
                else:
                    route_kind = "federated" if route["target_gateway_id"] else "local"
                    if route_kind == "federated":
                        peer = conn.execute("SELECT status FROM federation_peers WHERE gateway_id=?",
                                            (route["target_gateway_id"],)).fetchone()
                        if peer is None or peer["status"] != "active":
                            destination_denied = True
                    policy_destination = route["destination_key"]
                    resolved_destination = route["target_gateway_id"] or route["destination_key"]
            policy_query = """SELECT allowed_message_types FROM partner_destinations
                              WHERE partner_id=? AND destination_key=? AND enabled=1"""
            if DATABASE_IS_POSTGRES:
                policy_query += " FOR SHARE"
            policy = None if destination_denied else conn.execute(
                policy_query, (partner["partner_id"], policy_destination)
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
                                payload_json, received_at, logical_address, route_kind)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            (
                                partner["partner_id"], body.messageId, resolved_destination,
                                body.messageType, timestamp.astimezone(timezone.utc).isoformat(),
                                payload_json, received_at, body.logicalAddress, route_kind,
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
        "route_kind": route_kind,
        "destination": resolved_destination,
        "logicalAddress": body.logicalAddress,
        "received_at": received_at,
    }


@app.get("/api/iilp/v1/partner/messages/{message_id}/status")
def get_partner_message_status(message_id: str, partner: dict[str, str] = Depends(authenticated_partner)) -> dict[str, Any]:
    """Return the authenticated partner's outbox execution state for one message."""
    with connect_db() as conn:
        row = conn.execute(
            """SELECT m.message_id,m.logical_address,m.route_kind,j.status,j.attempt_count,
                      j.last_error,j.created_at,j.updated_at
               FROM messages m JOIN delivery_jobs j ON j.partner_id=m.partner_id AND j.message_id=m.message_id
               WHERE m.partner_id=? AND m.message_id=?""", (partner["partner_id"], message_id)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Message status not found.")
    return dict(row)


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

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]