"""Best-effort event reporter for the INFILINK IILP Gateway."""
from __future__ import annotations
import hashlib
import hmac
import json
import os
import time
import urllib.request
import uuid


def emit_sentinel_event(event_type: str, outcome: str, partner_id: str | None = None) -> None:
    endpoint = os.getenv("SENTINEL_EVENTS_URL", "").rstrip("/")
    secret = os.getenv("SENTINEL_IILP_GATEWAY_SECRET", "")
    if not endpoint or not secret:
        return
    event = {
        "event_id": uuid.uuid4().hex,
        "event_type": event_type,
        "outcome": outcome,
        "partner_id": partner_id,
        "occurred_at": int(time.time()),
    }
    body = json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")
    timestamp = str(int(time.time()))
    signature = hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        endpoint + "/v1/events", data=body, method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Sentinel-Timestamp": timestamp,
            "X-Sentinel-Signature": signature,
            "X-Sentinel-Nonce": uuid.uuid4().hex,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=2) as response:
            response.read(1024)
    except Exception:
        # Monitoring must never take down gateway request processing.
        return
