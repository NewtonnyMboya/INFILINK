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
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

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


@contextmanager
def connect_db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with connect_db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS partners (
            partner_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            token_hash TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('active','revoked')),
            created_at TEXT NOT NULL,
            revoked_at TEXT,
            rate_limit_per_minute INTEGER NOT NULL DEFAULT 60,
            daily_quota INTEGER NOT NULL DEFAULT 10000
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            partner_id TEXT NOT NULL REFERENCES partners(partner_id),
            message_id TEXT NOT NULL,
            destination TEXT NOT NULL,
            message_type TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            received_at TEXT NOT NULL,
            UNIQUE(partner_id, message_id)
        );
        CREATE INDEX IF NOT EXISTS idx_messages_partner_received
            ON messages(partner_id, received_at DESC);
        CREATE TABLE IF NOT EXISTS delivery_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            partner_id TEXT NOT NULL,
            message_id TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','processing','delivered','failed')),
            attempt_count INTEGER NOT NULL DEFAULT 0,
            available_at TEXT NOT NULL,
            last_error TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(partner_id, message_id),
            FOREIGN KEY(partner_id, message_id) REFERENCES messages(partner_id, message_id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_delivery_jobs_ready
            ON delivery_jobs(status, available_at, id);
        CREATE TABLE IF NOT EXISTS request_nonces (
            partner_id TEXT NOT NULL REFERENCES partners(partner_id) ON DELETE CASCADE,
            nonce TEXT NOT NULL,
            request_timestamp INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY(partner_id, nonce)
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            partner_id TEXT,
            event_type TEXT NOT NULL,
            outcome TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
        """)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(partners)")}
        if "rate_limit_per_minute" not in columns:
            conn.execute("ALTER TABLE partners ADD COLUMN rate_limit_per_minute INTEGER NOT NULL DEFAULT 60")
        if "daily_quota" not in columns:
            conn.execute("ALTER TABLE partners ADD COLUMN daily_quota INTEGER NOT NULL DEFAULT 10000")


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
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="IILP request nonce has already been used.")


class PartnerCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    partner_id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
    display_name: str = Field(min_length=2, max_length=120)
    rate_limit_per_minute: int = Field(default=60, ge=1, le=10000)
    daily_quota: int = Field(default=10000, ge=1, le=10000000)


class MessageEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    messageId: str = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    source: str | None = Field(default=None, max_length=128)
    destination: str = Field(min_length=1, max_length=128)
    messageType: str = Field(min_length=1, max_length=128)
    timestamp: datetime
    payload: dict[str, Any]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "iilp-gateway", "version": APP_VERSION}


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
    except sqlite3.IntegrityError:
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
    with connect_db() as conn:
        recent = conn.execute("SELECT COUNT(*) n FROM request_nonces WHERE partner_id=? AND request_timestamp>=?", (partner["partner_id"],int(time.time())-60)).fetchone()["n"]
        today = utc_now().date().isoformat()
        accepted_today = conn.execute("SELECT COUNT(*) n FROM messages WHERE partner_id=? AND received_at>=?", (partner["partner_id"],today+"T00:00:00+00:00")).fetchone()["n"]
    if recent > partner.get("rate_limit_per_minute",DEFAULT_RATE_LIMIT):
        audit_event(partner["partner_id"],"message.rate_limit","rejected","Per-minute partner request limit exceeded")
        raise HTTPException(status_code=429,detail="Partner request rate limit exceeded.")
    if accepted_today >= partner.get("daily_quota",DEFAULT_DAILY_QUOTA):
        audit_event(partner["partner_id"],"message.daily_quota","rejected","Daily partner message quota exceeded")
        raise HTTPException(status_code=429,detail="Partner daily message quota exceeded.")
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

    payload_json = json.dumps(body.payload, separators=(",", ":"), sort_keys=True)
    received_at = iso_now()
    try:
        with connect_db() as conn:
            conn.execute(
                """INSERT INTO messages
                   (partner_id, message_id, destination, message_type, timestamp,
                    payload_json, received_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    partner["partner_id"],
                    body.messageId,
                    body.destination,
                    body.messageType,
                    timestamp.astimezone(timezone.utc).isoformat(),
                    payload_json,
                    received_at,
                ),
            )
            conn.execute(
                """INSERT INTO delivery_jobs
                   (partner_id, message_id, status, attempt_count, available_at, created_at, updated_at)
                   VALUES (?, ?, 'pending', 0, ?, ?, ?)""",
                (partner["partner_id"], body.messageId, received_at, received_at, received_at),
            )
    except sqlite3.IntegrityError:
        audit_event(partner["partner_id"],"message.accepted","duplicate","Duplicate message identifier")
        raise HTTPException(status_code=409, detail="Duplicate messageId for this partner.")
    audit_event(partner["partner_id"],"message.accepted","success","IILP message accepted")
    return {
        "messageId": body.messageId,
        "partner_id": partner["partner_id"],
        "status": "accepted",
        "received_at": received_at,
    }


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
