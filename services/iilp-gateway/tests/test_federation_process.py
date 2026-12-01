"""Process-boundary federation acceptance over a real mTLS listener.

The receiver runs as an independent Uvicorn process with its own SQLite file.
A second Python process invokes the production adapter's signing/acknowledgement
logic; only its network dialer is replaced to permit loopback and an ephemeral
test port. Production endpoint validation and public-address policy are unchanged.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from datetime import datetime, timezone

import httpx
import pytest


ROOT = Path(__file__).resolve().parents[1]


def _openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, text=True)


def _make_certificates(directory: Path):
    ca_key, ca_cert = directory / "ca.key", directory / "ca.pem"
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key,
             "-out", ca_cert, "-days", "2", "-subj", "/CN=IILP-Process-Test-CA",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    files = {}
    for name, common_name, extensions in (
        ("server", "localhost",
         "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment"),
        ("client", "gateway-west-01",
         "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature,keyEncipherment"),
    ):
        key, csr, cert = (directory / f"{name}.{suffix}" for suffix in ("key", "csr", "pem"))
        _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                 "-out", csr, "-subj", f"/CN={common_name}")
        ext = directory / f"{name}.ext"
        ext.write_text(extensions + "\n")
        _openssl("x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
                 "-CAcreateserial", "-out", cert, "-days", "2", "-extfile", ext)
        files[name + "_key"] = key
        files[name + "_cert"] = cert
    files["ca_cert"] = ca_cert
    return files


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _start_receiver(env, port, certs, log_path):
    command = [
        sys.executable, "-m", "uvicorn", "app:app",
        "--host", "127.0.0.1", "--port", str(port),
        "--ssl-certfile", str(certs["server_cert"]),
        "--ssl-keyfile", str(certs["server_key"]),
        "--ssl-ca-certs", str(certs["ca_cert"]),
        "--ssl-cert-reqs", "2",
        "--log-level", "warning",
    ]
    log = open(log_path, "ab")
    process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
    process._test_log = log
    return process


def _wait_ready(process, client, base_url):
    deadline = time.monotonic() + 15
    last_error = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"receiver process exited with {process.returncode}")
        try:
            response = client.get(base_url + "/health")
            if response.status_code == 200:
                return
            last_error = f"HTTP {response.status_code}: {response.text}"
        except Exception as exc:
            last_error = repr(exc)
        time.sleep(0.1)
    raise AssertionError(f"receiver did not become ready: {last_error}")


_SENDER_SCRIPT = r'''
import http.client, json, ssl, sys
from urllib.parse import urlsplit
import federation_adapter as adapter

def test_process_transport(url, body, headers, timeout, ca_file, cert_file, key_file):
    parsed = urlsplit(url)
    context = ssl.create_default_context(cafile=ca_file)
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    connection = http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=timeout, context=context)
    try:
        connection.request("POST", "/api/iilp/v1/federation/messages", body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.read(65537)
    finally:
        connection.close()

adapter._post_mtls = test_process_transport
job = json.loads(sys.argv[1])
try:
    print(json.dumps(adapter.send_delivery(job), separators=(",", ":")))
except Exception as exc:
    print(type(exc).__name__ + ": " + str(exc), file=sys.stderr)
    raise
'''


def _send_from_separate_process(job, endpoint, token, certs, env):
    sender_env = env.copy()
    sender_env.update({
        "IILP_GATEWAY_ID": "gateway-west-01",
        "IILP_FEDERATION_ENDPOINTS": json.dumps({"gateway-east-01": endpoint}),
        "IILP_FEDERATION_PEER_TOKENS": json.dumps({"gateway-east-01": token}),
        "IILP_FEDERATION_CA_FILE": str(certs["ca_cert"]),
        "IILP_FEDERATION_CLIENT_CERT_FILE": str(certs["client_cert"]),
        "IILP_FEDERATION_CLIENT_KEY_FILE": str(certs["client_key"]),
    })
    result = subprocess.run(
        [sys.executable, "-c", _SENDER_SCRIPT, json.dumps(job)],
        cwd=ROOT, env=sender_env, text=True, capture_output=True, timeout=20,
    )
    return result


def test_independent_gateway_process_mtls_persistence_duplicate_and_revocation(tmp_path):
    certs = _make_certificates(tmp_path)
    port = _free_port()
    base_url = f"https://localhost:{port}"
    admin_key = "A" * 48
    receiver_env = os.environ.copy()
    receiver_env.update({
        "IILP_DB_PATH": str(tmp_path / "receiver.sqlite3"),
        "IILP_GATEWAY_ID": "gateway-east-01",
        "IILP_ADMIN_KEY": admin_key,
        "IILP_TOKEN_PEPPER": "P" * 48,
        "PYTHONPATH": str(ROOT),
    })
    process = _start_receiver(receiver_env, port, certs, tmp_path / "receiver.log")
    client_tls = ssl.create_default_context(cafile=str(certs["ca_cert"]))
    client_tls.load_cert_chain(str(certs["client_cert"]), str(certs["client_key"]))
    client = httpx.Client(verify=client_tls, timeout=5, trust_env=False)
    try:
        _wait_ready(process, client, base_url)
        admin = {"Authorization": "Bearer " + admin_key}
        registered = client.post(
            base_url + "/api/iilp/v1/federation/peers", headers=admin,
            json={"gateway_id": "gateway-west-01", "display_name": "West Process Gateway"},
        )
        assert registered.status_code == 201, registered.text
        peer_token = registered.json()["api_token"]
        activated = client.post(
            base_url + "/api/iilp/v1/federation/peers/gateway-west-01/activate",
            headers=admin,
        )
        assert activated.status_code == 200, activated.text

        job = {
            "destination": "gateway-east-01",
            "partner_id": "partner-west",
            "message_id": "process-boundary-0001",
            "message_type": "invoice.created",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "payload": {"invoice": "INV-PROCESS-1"},
        }
        first = _send_from_separate_process(job, base_url, peer_token, certs, receiver_env)
        assert first.returncode == 0, first.stderr
        assert json.loads(first.stdout)["status"] == "accepted"

        # Retry the same message ID from a fresh sender process: inbox remains idempotent.
        duplicate = _send_from_separate_process(job, base_url, peer_token, certs, receiver_env)
        assert duplicate.returncode == 0, duplicate.stderr
        assert json.loads(duplicate.stdout)["duplicate"] is True
        listed = client.get(base_url + "/api/iilp/v1/federation/messages", headers=admin)
        assert listed.status_code == 200
        assert len(listed.json()["messages"]) == 1

        # A receiver restart must preserve the committed inbox row and peer state.
        process.terminate()
        time.sleep(0.25)
        process.kill()
        time.sleep(0.25)
        process._test_log.close()
        process = _start_receiver(receiver_env, port, certs, tmp_path / "receiver-restart.log")
        _wait_ready(process, client, base_url)
        after_restart = client.get(base_url + "/api/iilp/v1/federation/messages", headers=admin)
        assert after_restart.status_code == 200
        assert len(after_restart.json()["messages"]) == 1

        revoked = client.post(
            base_url + "/api/iilp/v1/federation/peers/gateway-west-01/revoke",
            headers=admin,
        )
        assert revoked.status_code == 200
        rejected = _send_from_separate_process(
            {**job, "message_id": "process-boundary-0002"}, base_url, peer_token, certs, receiver_env,
        )
        assert rejected.returncode != 0
        assert "HTTP 401" in rejected.stderr
        final_inbox = client.get(base_url + "/api/iilp/v1/federation/messages", headers=admin)
        assert [row["message_id"] for row in final_inbox.json()["messages"]] == [
            "process-boundary-0001"
        ]
    finally:
        client.close()
        if process.poll() is None:
            process.terminate()
            time.sleep(0.25)
            process.kill()
            time.sleep(0.25)
        if not process._test_log.closed:
            process._test_log.close()
