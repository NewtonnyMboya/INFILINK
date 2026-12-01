#!/usr/bin/env python3
"""Run authenticated, bidirectional IILP canaries against two staging gateways.

Secrets are read from two permission-restricted KEY=VALUE files and are never
printed. The production federation adapter enforces HTTPS, public DNS, mTLS,
HMAC signing, and acknowledgement validation.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import federation_adapter  # noqa: E402

REQUIRED = (
    "IILP_GATEWAY_ID",
    "IILP_FEDERATION_ENDPOINTS",
    "IILP_FEDERATION_PEER_TOKENS",
    "IILP_FEDERATION_CA_FILE",
    "IILP_FEDERATION_CLIENT_CERT_FILE",
    "IILP_FEDERATION_CLIENT_KEY_FILE",
)


def read_env(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise ValueError(f"configuration file not found: {path}")
    if path.stat().st_mode & 0o077:
        raise ValueError(f"configuration file permissions must be 0600 or stricter: {path}")
    values: dict[str, str] = {}
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            raise ValueError(f"invalid KEY=VALUE syntax in {path.name}:{number}")
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if not key.replace("_", "").isalnum() or not key[0].isalpha():
            raise ValueError(f"invalid environment key in {path.name}:{number}")
        if value.startswith(("'", '"')) and value.endswith(value[0]) and len(value) >= 2:
            value = value[1:-1]
        if key in values:
            raise ValueError(f"duplicate environment key {key} in {path.name}")
        values[key] = value
    missing = [key for key in REQUIRED if not values.get(key)]
    if missing:
        raise ValueError(f"{path.name} missing required settings: {', '.join(missing)}")
    return values


def run_direction(label: str, local: dict[str, str], expected_peer: str) -> dict:
    endpoints = json.loads(local["IILP_FEDERATION_ENDPOINTS"])
    tokens = json.loads(local["IILP_FEDERATION_PEER_TOKENS"])
    if not isinstance(endpoints, dict) or not isinstance(tokens, dict):
        raise ValueError(f"{label}: endpoint and token settings must be JSON objects")
    if set(endpoints) != {expected_peer} or set(tokens) != {expected_peer}:
        raise ValueError(f"{label}: must configure exactly the opposite gateway {expected_peer}")
    prior = {key: os.environ.get(key) for key in local}
    try:
        os.environ.update(local)
        message_id = "canary-" + uuid.uuid4().hex
        job = {
            "destination": expected_peer,
            "partner_id": "infilink-staging-canary",
            "message_id": message_id,
            "message_type": "iilp.canary",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": {"purpose": "staging-bidirectional-acceptance", "canary_id": message_id},
        }
        first = federation_adapter.send_delivery(job)
        if first.get("status") != "accepted" or first.get("messageId") != message_id:
            raise RuntimeError(f"{label}: first delivery acknowledgement failed validation")
        second = federation_adapter.send_delivery(job)
        if second.get("status") != "accepted" or second.get("messageId") != message_id:
            raise RuntimeError(f"{label}: idempotent retry acknowledgement failed validation")
        if second.get("duplicate") is not True:
            raise RuntimeError(f"{label}: retry was not acknowledged as a duplicate")
        return {"direction": label, "source": local["IILP_GATEWAY_ID"],
                "destination": expected_peer, "first_delivery": "accepted",
                "retry": "accepted_duplicate", "message_id": message_id}
    finally:
        for key, value in prior.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--west-env", type=Path, required=True)
    parser.add_argument("--east-env", type=Path, required=True)
    parser.add_argument("--confirm-staging", action="store_true",
                        help="required acknowledgement that both endpoints are intended staging systems")
    args = parser.parse_args()
    if not args.confirm_staging:
        parser.error("refusing to send canaries without --confirm-staging")
    try:
        west = read_env(args.west_env)
        east = read_env(args.east_env)
        if west["IILP_GATEWAY_ID"] == east["IILP_GATEWAY_ID"]:
            raise ValueError("west and east gateway IDs must be distinct")
        results = [
            run_direction("west_to_east", west, east["IILP_GATEWAY_ID"]),
            run_direction("east_to_west", east, west["IILP_GATEWAY_ID"]),
        ]
    except (OSError, ValueError, json.JSONDecodeError, RuntimeError,
            federation_adapter.FederationConfigurationError,
            federation_adapter.FederationDeliveryError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"status": "passed", "directions": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
