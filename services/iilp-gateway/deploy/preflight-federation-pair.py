#!/usr/bin/env python3
"""Fail-closed preflight for a two-gateway IILP staging deployment."""
from __future__ import annotations
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PLACEHOLDERS = ("REPLACE_", "CHANGE_ME", "TODO", "example.com", "example.net")

def env_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise ValueError(f"missing env file: {path}")
    values: dict[str, str] = {}
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"{path}:{number}: expected KEY=VALUE")
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ValueError(f"{path}:{number}: invalid key {key!r}")
        if value.startswith(("'", '"')) and value.endswith(value[0]):
            value = value[1:-1]
        values[key] = value
    return values

def run(*args: str) -> str:
    return subprocess.run(args, check=True, text=True, capture_output=True).stdout

def run_bytes(*args: str, input_bytes: bytes | None = None) -> bytes:
    return subprocess.run(args, input=input_bytes, check=True, capture_output=True).stdout

def require_real(label: str, value: str) -> None:
    if not value or any(token.lower() in value.lower() for token in PLACEHOLDERS):
        raise ValueError(f"{label} is empty or still contains a template placeholder")

def cert_check(ca: Path, cert: Path, key: Path, purpose: str, hostname: str | None = None) -> None:
    for item in (ca, cert, key):
        if not item.is_file() or not os.access(item, os.R_OK):
            raise ValueError(f"missing/unreadable TLS file: {item}")
    mode = key.stat().st_mode & 0o777
    if mode & 0o077:
        raise ValueError(f"private key permissions must be 0600 or stricter: {key} is {mode:o}")
    run("openssl", "verify", "-purpose", purpose, "-CAfile", str(ca), str(cert))
    run("openssl", "x509", "-in", str(cert), "-noout", "-checkend", "2592000")
    ext = run("openssl", "x509", "-in", str(cert), "-noout", "-ext", "extendedKeyUsage")
    expected = "TLS Web Client Authentication" if purpose == "sslclient" else "TLS Web Server Authentication"
    if expected not in ext:
        raise ValueError(f"{cert} lacks required {expected} EKU")
    if hostname:
        run("openssl", "x509", "-in", str(cert), "-noout", "-checkhost", hostname)
    cert_pub = run("openssl", "x509", "-in", str(cert), "-pubkey", "-noout").encode()
    cert_der = run_bytes("openssl", "pkey", "-pubin", "-outform", "DER", input_bytes=cert_pub)
    key_der = run_bytes("openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER")
    if cert_der != key_der:
        raise ValueError(f"certificate/private key mismatch: {cert}")

def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for side in ("west", "east"):
        p.add_argument(f"--{side}-runtime", required=True, type=Path)
        p.add_argument(f"--{side}-worker", required=True, type=Path)
        p.add_argument(f"--{side}-tls", required=True, type=Path)
        p.add_argument(f"--{side}-server-cert", required=True, type=Path)
        p.add_argument(f"--{side}-server-key", required=True, type=Path)
    args = p.parse_args()
    configs = {}
    for side in ("west", "east"):
        runtime = env_file(getattr(args, f"{side}_runtime"))
        worker = env_file(getattr(args, f"{side}_worker"))
        gateway_id = runtime.get("IILP_GATEWAY_ID")
        if not gateway_id or worker.get("IILP_GATEWAY_ID") != gateway_id:
            raise ValueError(f"{side}: runtime and worker gateway IDs must match")
        db = urlparse(runtime.get("IILP_DATABASE_URL", ""))
        if db.scheme not in ("postgres", "postgresql") or not db.hostname or not db.path.strip("/"):
            raise ValueError(f"{side}: IILP_DATABASE_URL must be a PostgreSQL URL with host and database")
        if parse_qs(db.query).get("sslmode", [""])[0] != "verify-full":
            raise ValueError(f"{side}: PostgreSQL URL must set sslmode=verify-full")
        require_real(f"{side} database URL", runtime.get("IILP_DATABASE_URL", ""))
        admin_key = runtime.get("IILP_ADMIN_KEY", "")
        token_pepper = runtime.get("IILP_TOKEN_PEPPER", "")
        require_real(f"{side} admin key", admin_key)
        require_real(f"{side} token pepper", token_pepper)
        if len(admin_key) < 32 or len(token_pepper) < 32:
            raise ValueError(f"{side}: admin key and token pepper must each be at least 32 characters")
        try:
            endpoints = json.loads(worker.get("IILP_FEDERATION_ENDPOINTS", "{}"))
            tokens = json.loads(worker.get("IILP_FEDERATION_PEER_TOKENS", "{}"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{side}: federation endpoint/token maps must contain valid JSON objects") from exc
        if not isinstance(endpoints, dict) or not isinstance(tokens, dict):
            raise ValueError(f"{side}: federation endpoint/token maps must be JSON objects")
        if len(endpoints) != 1 or len(tokens) != 1:
            raise ValueError(f"{side}: configure exactly one opposite peer endpoint and token for pair bootstrap")
        if set(endpoints) != set(tokens):
            raise ValueError(f"{side}: peer endpoint and token maps must contain the same gateway ID")
        tls = getattr(args, f"{side}_tls")
        # The local client certificate is authenticated by the *remote* gateway.
        # Validate it against the receiver's trust bundle, not our own bundle.
        endpoint_value = next(iter(endpoints.values()))
        require_real(f"{side} peer endpoint", endpoint_value)
        endpoint = urlparse(endpoint_value)
        host = endpoint.hostname
        if not host or endpoint.scheme != "https" or endpoint.port not in (None, 443) or endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment or endpoint.username or endpoint.password:
            raise ValueError(f"{side}: peer endpoint must be a clean HTTPS origin on port 443")
        configs[side] = {"id": gateway_id, "db": (db.hostname, db.port or 5432, db.path.strip("/")), "peer": next(iter(endpoints)), "peer_host": host, "tokens": tokens, "tls": tls}
    west, east = configs["west"], configs["east"]
    if west["id"] == east["id"] or west["db"] == east["db"]:
        raise ValueError("gateways must have unique IDs and distinct PostgreSQL host/port/database tuples")
    if west["peer"] != east["id"] or east["peer"] != west["id"]:
        raise ValueError("each gateway endpoint map must point to the opposite gateway ID")
    if west["peer_host"] == east["peer_host"]:
        raise ValueError("gateway peer endpoints must use distinct DNS names")
    # Each trust bundle belongs to the receiving gateway and must trust the
    # opposite gateway's client and server leaves. This supports independent
    # CA roots: west trusts east-ca; east trusts west-ca.
    cert_check(east["tls"] / "ca.pem", west["tls"] / "client.pem", west["tls"] / "client.key", "sslclient")
    cert_check(west["tls"] / "ca.pem", east["tls"] / "client.pem", east["tls"] / "client.key", "sslclient")
    cert_check(east["tls"] / "ca.pem", args.west_server_cert, args.west_server_key, "sslserver", east["peer_host"])
    cert_check(west["tls"] / "ca.pem", args.east_server_cert, args.east_server_key, "sslserver", west["peer_host"])
    for side in ("west", "east"):
        peer_token = next(iter(configs[side]["tokens"].values()))
        require_real(f"{side} peer token", peer_token if isinstance(peer_token, str) else "")
        if len(peer_token) < 32:
            raise ValueError(f"{side}: receiver-issued peer token must be at least 32 characters")
    print("PASS: unique gateway IDs; distinct PostgreSQL databases with sslmode=verify-full; reciprocal HTTPS peers; valid 30-day client/server certificate chains, EKUs, SANs and key matches; protected private-key permissions; non-placeholder secrets.")
    print("NOTE: this is a preflight only. It does not deploy containers, prove external reachability, or verify that the peer token was activated by the remote operator.")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
