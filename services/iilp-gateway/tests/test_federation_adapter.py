import hashlib
import hmac
import json
import time

import pytest

import federation_adapter as adapter


def test_federation_adapter_signs_and_validates_remote_ack(monkeypatch, tmp_path):
    ca, cert, key = (tmp_path / name for name in ("ca.pem", "client.pem", "client.key"))
    for path in (ca, cert, key):
        path.write_text("test-only-placeholder")
    monkeypatch.setenv("IILP_GATEWAY_ID", "gateway-west-01")
    monkeypatch.setenv("IILP_FEDERATION_ENDPOINTS", json.dumps({"gateway-east-01": "https://east.example.net"}))
    monkeypatch.setenv("IILP_FEDERATION_PEER_TOKENS", json.dumps({"gateway-east-01": "T" * 48}))
    monkeypatch.setenv("IILP_FEDERATION_CA_FILE", str(ca))
    monkeypatch.setenv("IILP_FEDERATION_CLIENT_CERT_FILE", str(cert))
    monkeypatch.setenv("IILP_FEDERATION_CLIENT_KEY_FILE", str(key))
    captured = {}

    def fake_post(url, body, headers, timeout, ca_file, cert_file, key_file):
        captured.update(url=url, body=json.loads(body), headers=headers, timeout=timeout)
        return 202, json.dumps({"messageId": "fed-message-0001", "status": "accepted", "duplicate": False}).encode()

    monkeypatch.setattr(adapter, "_post_mtls", fake_post)
    job = {"destination": "gateway-east-01", "partner_id": "partner-west",
           "message_id": "fed-message-0001", "message_type": "invoice.created",
           "timestamp": "2026-12-01T10:00:00+00:00", "payload": {"invoice": "INV-1"}}
    result = adapter.send_delivery(job)
    assert result["status"] == "accepted"
    assert captured["body"]["source_gateway_id"] == "gateway-west-01"
    assert captured["body"]["messageId"] == job["message_id"]
    timestamp = captured["headers"]["X-IILP-Timestamp"]
    nonce = captured["headers"]["X-IILP-Nonce"]
    canonical = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + json.dumps(
        captured["body"], separators=(",", ":"), sort_keys=True
    ).encode()
    expected = hmac.new(("T" * 48).encode(), canonical, hashlib.sha256).hexdigest()
    assert hmac.compare_digest(expected, captured["headers"]["X-IILP-Signature"])
    assert captured["headers"]["Authorization"] == "Bearer " + "T" * 48


def test_federation_adapter_requires_mtls_material(monkeypatch):
    monkeypatch.setenv("IILP_GATEWAY_ID", "gateway-west-01")
    monkeypatch.setenv("IILP_FEDERATION_ENDPOINTS", '{"gateway-east-01":"https://east.example.net"}')
    monkeypatch.setenv("IILP_FEDERATION_PEER_TOKENS", '{"gateway-east-01":"' + "T" * 48 + '"}')
    monkeypatch.setenv("IILP_FEDERATION_CA_FILE", "/missing/ca.pem")
    monkeypatch.setenv("IILP_FEDERATION_CLIENT_CERT_FILE", "/missing/client.pem")
    monkeypatch.setenv("IILP_FEDERATION_CLIENT_KEY_FILE", "/missing/client.key")
    with pytest.raises(adapter.FederationConfigurationError, match="certificate"):
        adapter.send_delivery({"destination": "gateway-east-01"})


def test_federation_adapter_rejects_mismatched_ack(monkeypatch, tmp_path):
    ca, cert, key = (tmp_path / name for name in ("ca.pem", "client.pem", "client.key"))
    for path in (ca, cert, key):
        path.write_text("test-only-placeholder")
    monkeypatch.setenv("IILP_GATEWAY_ID", "gateway-west-01")
    monkeypatch.setenv("IILP_FEDERATION_ENDPOINTS", '{"gateway-east-01":"https://east.example.net"}')
    monkeypatch.setenv("IILP_FEDERATION_PEER_TOKENS", '{"gateway-east-01":"' + "T" * 48 + '"}')
    monkeypatch.setenv("IILP_FEDERATION_CA_FILE", str(ca))
    monkeypatch.setenv("IILP_FEDERATION_CLIENT_CERT_FILE", str(cert))
    monkeypatch.setenv("IILP_FEDERATION_CLIENT_KEY_FILE", str(key))
    monkeypatch.setattr(adapter, "_post_mtls", lambda *args: (202, b'{"messageId":"wrong-id","status":"accepted"}'))
    job = {"destination": "gateway-east-01", "partner_id": "partner-west",
           "message_id": "fed-message-0002", "message_type": "invoice.created",
           "timestamp": "2026-12-01T10:00:00+00:00", "payload": {}}
    with pytest.raises(adapter.FederationDeliveryError, match="does not match"):
        adapter.send_delivery(job)



def test_real_mutual_tls_transport_requires_and_presents_client_certificate(tmp_path):
    """Exercise a real TLS socket handshake with server-side client-cert enforcement."""
    import http.server
    import ssl
    import subprocess
    import threading

    ca_key, ca_cert = tmp_path / "ca.key", tmp_path / "ca.pem"
    server_key, server_csr, server_cert = tmp_path / "server.key", tmp_path / "server.csr", tmp_path / "server.pem"
    client_key, client_csr, client_cert = tmp_path / "client.key", tmp_path / "client.csr", tmp_path / "client.pem"

    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, text=True)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key,
            "-out", ca_cert, "-days", "1", "-subj", "/CN=IILP-Test-CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for key, csr, cert, common_name, extension in (
        (server_key, server_csr, server_cert, "localhost", "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment"),
        (client_key, client_csr, client_cert, "gateway-west-01", "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature,keyEncipherment"),
    ):
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                "-out", csr, "-subj", f"/CN={common_name}")
        ext = tmp_path / f"{common_name}.ext"
        ext.write_text(extension + "\n")
        openssl("x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
                "-CAcreateserial", "-out", cert, "-days", "1", "-extfile", ext)

    observed = {}
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            observed["path"] = self.path
            observed["body"] = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            observed["client_cert"] = self.connection.getpeercert()
            response = b'{"messageId":"fed-message-0001","status":"accepted"}'
            self.send_response(202)
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(server_cert, server_key)
    server_context.load_verify_locations(cafile=str(ca_cert))
    server_context.verify_mode = ssl.CERT_REQUIRED
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client_context = ssl.create_default_context(cafile=str(ca_cert))
    client_context.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
    connection = adapter._PinnedMTLSConnection(
        "localhost", "127.0.0.1", 5, client_context, port=server.server_address[1]
    )
    try:
        connection.request("POST", "/api/iilp/v1/federation/messages", body=b'{"messageId":"fed-message-0001"}',
                           headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        assert response.status == 202
        assert json.loads(response.read()) == {"messageId": "fed-message-0001", "status": "accepted"}
        assert observed["path"] == "/api/iilp/v1/federation/messages"
        assert observed["client_cert"]["subject"][0][0][1] == "gateway-west-01"
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_two_gateway_signed_delivery_over_mutual_tls_persists_once(tmp_path, monkeypatch):
    """Run a sender transport against an independently initialized receiver DB/API."""
    import hashlib
    import hmac
    import http.server
    import http.client
    import ssl
    import subprocess
    import threading
    import time
    import secrets
    from datetime import datetime, timezone
    from fastapi.testclient import TestClient
    import app as gateway
    import database

    receiver_db = tmp_path / "gateway-east.sqlite3"
    monkeypatch.setattr(database, "IS_POSTGRES", False)
    monkeypatch.setattr(database, "DATABASE_URL", "")
    monkeypatch.setattr(gateway, "DATABASE_IS_POSTGRES", False)
    monkeypatch.setattr(gateway, "DB_PATH", str(receiver_db))
    monkeypatch.setattr(gateway, "GATEWAY_ID", "gateway-east-01")
    monkeypatch.setattr(gateway, "ADMIN_KEY", "A" * 48)
    monkeypatch.setattr(gateway, "TOKEN_PEPPER", "P" * 48)
    gateway.init_db()
    receiver = TestClient(gateway.app)
    admin = {"Authorization": "Bearer " + "A" * 48}
    registered = receiver.post("/api/iilp/v1/federation/peers", headers=admin,
                               json={"gateway_id": "gateway-west-01", "display_name": "West Gateway"})
    assert registered.status_code == 201, registered.text
    peer_token = registered.json()["api_token"]
    activated = receiver.post("/api/iilp/v1/federation/peers/gateway-west-01/activate", headers=admin)
    assert activated.status_code == 200

    ca_key, ca_cert = tmp_path / "ca.key", tmp_path / "ca.pem"
    server_key, server_csr, server_cert = tmp_path / "server.key", tmp_path / "server.csr", tmp_path / "server.pem"
    client_key, client_csr, client_cert = tmp_path / "client.key", tmp_path / "client.csr", tmp_path / "client.pem"
    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, text=True)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key,
            "-out", ca_cert, "-days", "1", "-subj", "/CN=IILP-Integration-CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for key, csr, cert, cn, ext_text in (
        (server_key, server_csr, server_cert, "localhost", "subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment"),
        (client_key, client_csr, client_cert, "gateway-west-01", "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature,keyEncipherment"),
    ):
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                "-out", csr, "-subj", f"/CN={cn}")
        ext = tmp_path / f"{cn}.ext"
        ext.write_text(ext_text + "\n")
        openssl("x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
                "-CAcreateserial", "-out", cert, "-days", "1", "-extfile", ext)

    received = []
    class ReceiverHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            result = receiver.post(self.path, content=raw, headers={
                key: self.headers[key] for key in ("Authorization", "X-IILP-Timestamp", "X-IILP-Nonce", "X-IILP-Signature", "Content-Type")
            })
            received.append(result)
            if len(received) == 1:
                # Simulate the receiver committing the inbox row while its ACK is lost.
                self.close_connection = True
                return
            response = result.content
            self.send_response(result.status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ReceiverHandler)
    server.daemon_threads = True
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(server_cert, server_key)
    server_context.load_verify_locations(cafile=str(ca_cert))
    server_context.verify_mode = ssl.CERT_REQUIRED
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    body_obj = {"source_gateway_id": "gateway-west-01", "partner_id": "partner-west",
                "messageId": "fed-e2e-0001", "messageType": "invoice.created",
                "timestamp": datetime.now(timezone.utc).isoformat(), "payload": {"invoice": "INV-E2E-1"}}
    body = json.dumps(body_obj, separators=(",", ":"), sort_keys=True).encode()
    client_context = ssl.create_default_context(cafile=str(ca_cert))
    client_context.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))

    def send_once():
        timestamp = str(int(time.time()))
        nonce = secrets.token_urlsafe(24)
        canonical = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + body
        signature = hmac.new(peer_token.encode(), canonical, hashlib.sha256).hexdigest()
        connection = adapter._PinnedMTLSConnection("localhost", "127.0.0.1", 5, client_context,
                                                   port=server.server_address[1])
        try:
            connection.request("POST", "/api/iilp/v1/federation/messages", body=body, headers={
                "Content-Type": "application/json", "Authorization": "Bearer " + peer_token,
                "X-IILP-Timestamp": timestamp, "X-IILP-Nonce": nonce, "X-IILP-Signature": signature,
            })
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    try:
        with pytest.raises(http.client.HTTPException):
            send_once()
        retry_status, retry_ack = send_once()
        assert retry_status == 202
        assert retry_ack["messageId"] == "fed-e2e-0001"
        assert retry_ack["duplicate"] is True
        assert received[0].status_code == received[1].status_code == 202
        stored = receiver.get("/api/iilp/v1/federation/messages", headers=admin)
        assert len(stored.json()["messages"]) == 1
        assert stored.json()["messages"][0]["payload"] == {"invoice": "INV-E2E-1"}
        with gateway.connect_db() as conn:
            nonce_count = conn.execute("SELECT COUNT(*) AS n FROM federation_nonces WHERE gateway_id=?",
                                       ("gateway-west-01",)).fetchone()["n"]
        assert nonce_count == 2
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        receiver.close()


def test_mtls_certificate_rotation_accepts_old_and_new_client_cas_during_overlap(tmp_path):
    """A dual-CA trust bundle permits staged rotation, then rejects the retired CA."""
    import http.client
    import http.server
    import ssl
    import subprocess
    import threading

    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, text=True)

    cas = []
    for label in ("old", "new"):
        key, cert = tmp_path / f"{label}-ca.key", tmp_path / f"{label}-ca.pem"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                "-out", cert, "-days", "2", "-subj", f"/CN=IILP-{label}-CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        cas.append((key, cert))

    server_key, server_csr, server_cert = (tmp_path / name for name in ("server.key", "server.csr", "server.pem"))
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", server_key,
            "-out", server_csr, "-subj", "/CN=localhost")
    server_ext = tmp_path / "server.ext"
    server_ext.write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n")
    openssl("x509", "-req", "-in", server_csr, "-CA", cas[0][1], "-CAkey", cas[0][0],
            "-CAcreateserial", "-out", server_cert, "-days", "2", "-extfile", server_ext)

    client_material = []
    for label, (ca_key, ca_cert) in zip(("old", "new"), cas):
        key, csr, cert = (tmp_path / f"{label}-client.{suffix}" for suffix in ("key", "csr", "pem"))
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                "-out", csr, "-subj", "/CN=gateway-west-01")
        ext = tmp_path / f"{label}-client.ext"
        ext.write_text("extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature,keyEncipherment\n")
        openssl("x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key,
                "-CAcreateserial", "-out", cert, "-days", "2", "-extfile", ext)
        client_material.append((cert, key))

    trust_bundle = tmp_path / "overlap-ca-bundle.pem"
    trust_bundle.write_bytes(cas[0][1].read_bytes() + cas[1][1].read_bytes())
    observed = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            observed.append(self.connection.getpeercert()["issuer"])
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(server_cert, server_key)
    server_context.load_verify_locations(cafile=str(trust_bundle))
    server_context.verify_mode = ssl.CERT_REQUIRED
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        for cert, key in client_material:
            context = ssl.create_default_context(cafile=str(cas[0][1]))
            context.load_cert_chain(certfile=str(cert), keyfile=str(key))
            connection = adapter._PinnedMTLSConnection(
                "localhost", "127.0.0.1", 5, context, port=server.server_address[1]
            )
            try:
                connection.request("GET", "/rotation-check")
                response = connection.getresponse()
                assert response.status == 200
                assert response.read() == b"ok"
            finally:
                connection.close()
        assert len(observed) == 2
        assert observed[0][0][0][1] == "IILP-old-CA"
        assert observed[1][0][0][1] == "IILP-new-CA"

        # Retirement phase: restart the receiver with a trust context containing
        # only the replacement CA, matching a reverse-proxy trust-bundle reload.
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        retired_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        retired_context.load_cert_chain(server_cert, server_key)
        retired_context.load_verify_locations(cafile=str(cas[1][1]))
        retired_context.verify_mode = ssl.CERT_REQUIRED
        server = http.server.ThreadingHTTPServer(("127.0.0.1", server.server_address[1]), Handler)
        server.daemon_threads = True
        server.socket = retired_context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        old_cert, old_key = client_material[0]
        old_client_context = ssl.create_default_context(cafile=str(cas[0][1]))
        old_client_context.load_cert_chain(certfile=str(old_cert), keyfile=str(old_key))
        old_connection = adapter._PinnedMTLSConnection(
            "localhost", "127.0.0.1", 5, old_client_context, port=server.server_address[1]
        )
        try:
            with pytest.raises((ssl.SSLError, OSError, http.client.HTTPException)):
                old_connection.request("GET", "/after-old-ca-retirement")
                old_response = old_connection.getresponse()
                old_response.read()
        finally:
            old_connection.close()

        new_cert, new_key = client_material[1]
        new_client_context = ssl.create_default_context(cafile=str(cas[0][1]))
        new_client_context.load_cert_chain(certfile=str(new_cert), keyfile=str(new_key))
        new_connection = adapter._PinnedMTLSConnection(
            "localhost", "127.0.0.1", 5, new_client_context, port=server.server_address[1]
        )
        try:
            new_connection.request("GET", "/after-old-ca-retirement")
            new_response = new_connection.getresponse()
            assert new_response.status == 200
            assert new_response.read() == b"ok"
        finally:
            new_connection.close()
        assert len(observed) == 3
        assert observed[-1][0][0][1] == "IILP-new-CA"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_federation_probe_authenticates_peer_identity_and_signed_handshake(monkeypatch, tmp_path):
    ca, cert, key = (tmp_path / name for name in ("ca.pem", "client.pem", "client.key"))
    for path in (ca, cert, key): path.write_text("test-only-placeholder")
    monkeypatch.setenv("IILP_GATEWAY_ID", "gateway-west-01")
    monkeypatch.setenv("IILP_FEDERATION_ENDPOINTS", json.dumps({"gateway-east-01": "https://east.example.net"}))
    monkeypatch.setenv("IILP_FEDERATION_PEER_TOKENS", json.dumps({"gateway-east-01": "T" * 48}))
    monkeypatch.setenv("IILP_FEDERATION_CA_FILE", str(ca))
    monkeypatch.setenv("IILP_FEDERATION_CLIENT_CERT_FILE", str(cert))
    monkeypatch.setenv("IILP_FEDERATION_CLIENT_KEY_FILE", str(key))
    captured = {}
    def fake_post(url, body, headers, timeout, ca_file, cert_file, key_file, path):
        captured.update(url=url, body=json.loads(body), headers=headers, path=path)
        ack = {"status":"authenticated", "gateway_id":"gateway-east-01",
               "peer_gateway_id":"gateway-west-01", "protocol_version":"1.0",
               "capabilities":["signed-handshake"]}
        return 200, json.dumps(ack).encode()
    monkeypatch.setattr(adapter, "_post_mtls", fake_post)
    result = adapter.probe_peer("gateway-east-01")
    assert result["status"] == "healthy"
    assert captured["path"] == "/api/iilp/v1/federation/handshake"
    timestamp, nonce = captured["headers"]["X-IILP-Timestamp"], captured["headers"]["X-IILP-Nonce"]
    canonical = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + json.dumps(
        captured["body"], separators=(",", ":"), sort_keys=True).encode()
    expected = hmac.new(("T" * 48).encode(), canonical, hashlib.sha256).hexdigest()
    assert hmac.compare_digest(expected, captured["headers"]["X-IILP-Signature"])


def test_federation_probe_rejects_wrong_remote_identity(monkeypatch, tmp_path):
    ca, cert, key = (tmp_path / name for name in ("ca.pem", "client.pem", "client.key"))
    for path in (ca, cert, key): path.write_text("test-only-placeholder")
    monkeypatch.setenv("IILP_GATEWAY_ID", "gateway-west-01")
    monkeypatch.setenv("IILP_FEDERATION_ENDPOINTS", '{"gateway-east-01":"https://east.example.net"}')
    monkeypatch.setenv("IILP_FEDERATION_PEER_TOKENS", '{"gateway-east-01":"' + "T" * 48 + '"}')
    monkeypatch.setenv("IILP_FEDERATION_CA_FILE", str(ca))
    monkeypatch.setenv("IILP_FEDERATION_CLIENT_CERT_FILE", str(cert))
    monkeypatch.setenv("IILP_FEDERATION_CLIENT_KEY_FILE", str(key))
    monkeypatch.setattr(adapter, "_post_mtls", lambda *a, **k: (200,
        b'{"status":"authenticated","gateway_id":"attacker","peer_gateway_id":"gateway-west-01","protocol_version":"1.0","capabilities":["signed-handshake"]}'))
    assert adapter.probe_peer("gateway-east-01")["status"] == "unhealthy"

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]