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
