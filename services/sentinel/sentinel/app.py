"""Minimal standard-library Sentinel service; passive and safe by default."""
from __future__ import annotations
import hashlib
import hmac
import json
import os
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

STARTED = time.time()
LOCK = threading.Lock()
COUNTERS = {"requests": 0, "hmac_valid": 0, "hmac_rejected": 0, "events_accepted": 0, "events_rejected": 0}
EVENT_NONCES: dict[str, int] = {}
ALLOWED_EVENT_TYPES = {"partner.registered", "partner.revoked", "message.signature", "message.rate_limit", "message.daily_quota", "message.accepted", "gateway.error"}
ALLOWED_OUTCOMES = {"success", "rejected", "duplicate", "not_found", "accepted"}
MAX_BODY = 256 * 1024
AUDIT_PATH = Path(os.getenv("SENTINEL_AUDIT_FILE", "./var/sentinel-audit.jsonl"))


def audit(event: str, **fields: object) -> None:
    record = {"time": datetime.now(timezone.utc).isoformat(), "service": "infilink-sentinel", "event": event, **fields}
    AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, separators=(",", ":"), sort_keys=True) + "\\n"
    with LOCK:
        fd = os.open(AUDIT_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)


def verify_hmac(timestamp: str, body: bytes, signature: str, secret: str, skew_seconds: int = 300, now: int | None = None) -> bool:
    if not secret or not timestamp or not signature:
        return False
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False
    current = int(time.time()) if now is None else now
    if abs(current - ts) > skew_seconds:
        return False
    expected = hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.lower())


class Handler(BaseHTTPRequestHandler):
    server_version = "INFILINK-SENTINEL"

    def log_message(self, fmt, *args):
        # Do not log headers, signatures, secrets, or request bodies.
        super().log_message(fmt, *args)

    def send_json(self, status: int, payload: dict) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        with LOCK:
            COUNTERS["requests"] += 1
            counters = dict(COUNTERS)
        if self.path == "/health":
            self.send_json(200, {"status": "ok", "service": "infilink-sentinel", "uptime_seconds": int(time.time() - STARTED)})
        elif self.path == "/metrics":
            self.send_json(200, {"service": "infilink-sentinel", "counters": counters})
        else:
            self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        if self.path == "/v1/events":
            self.handle_event()
            return
        if self.path != "/v1/verify":
            self.send_json(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            self.send_json(413, {"error": "invalid_body_size"})
            return
        body = self.rfile.read(length)
        valid = verify_hmac(self.headers.get("X-Sentinel-Timestamp", ""), body,
                            self.headers.get("X-Sentinel-Signature", ""),
                            os.getenv("SENTINEL_HMAC_SECRET", ""))
        with LOCK:
            COUNTERS["requests"] += 1
            COUNTERS["hmac_valid" if valid else "hmac_rejected"] += 1
        audit("hmac_verification", result="accepted" if valid else "rejected", remote_ip=self.client_address[0])
        self.send_json(200 if valid else 401, {"verified": valid})


    def handle_event(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0 or length > 16 * 1024:
            self.send_json(413, {"error": "invalid_body_size"})
            return
        body = self.rfile.read(length)
        secret = os.getenv("SENTINEL_IILP_GATEWAY_SECRET", "")
        timestamp = self.headers.get("X-Sentinel-Timestamp", "")
        signature = self.headers.get("X-Sentinel-Signature", "")
        nonce = self.headers.get("X-Sentinel-Nonce", "")
        valid = bool(nonce and 16 <= len(nonce) <= 128 and nonce.isascii()
                     and verify_hmac(timestamp, body, signature, secret))
        event = None
        if valid:
            try:
                event = json.loads(body)
                valid = (isinstance(event, dict)
                         and set(event).issubset({"event_id", "event_type", "outcome", "partner_id", "occurred_at"})
                         and isinstance(event.get("event_id"), str) and 8 <= len(event["event_id"]) <= 128
                         and event.get("event_type") in ALLOWED_EVENT_TYPES
                         and event.get("outcome") in ALLOWED_OUTCOMES
                         and (event.get("partner_id") is None or
                              (isinstance(event.get("partner_id"), str) and len(event["partner_id"]) <= 64)))
            except (ValueError, TypeError):
                valid = False
        now = int(time.time())
        with LOCK:
            for old_nonce, expiry in list(EVENT_NONCES.items()):
                if expiry < now:
                    EVENT_NONCES.pop(old_nonce, None)
            replay = valid and nonce in EVENT_NONCES
            if valid and not replay:
                EVENT_NONCES[nonce] = now + 600
                COUNTERS["events_accepted"] += 1
            else:
                COUNTERS["events_rejected"] += 1
            COUNTERS["requests"] += 1
        if not valid or replay:
            self.send_json(409 if replay else 401, {"accepted": False, "error": "replayed_event" if replay else "invalid_event"})
            return
        audit("gateway_event", event_id=event["event_id"], event_type=event["event_type"],
              outcome=event["outcome"], partner_id=event.get("partner_id"),
              source="iilp-gateway", remote_ip=self.client_address[0])
        self.send_json(202, {"accepted": True, "event_id": event["event_id"]})


def main() -> None:
    host = os.getenv("SENTINEL_HOST", "127.0.0.1")
    port = int(os.getenv("SENTINEL_PORT", "8090"))
    if host == "0.0.0.0" and os.getenv("SENTINEL_ALLOW_PUBLIC_BIND") != "1":
        raise SystemExit("Refusing public bind. Configure TLS, firewall and proxy controls first.")
    audit("service_start", host=host, port=port)
    ThreadingHTTPServer((host, port), Handler).serve_forever()
