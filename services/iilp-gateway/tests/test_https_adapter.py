import json

import pytest

import https_adapter


def _job():
    return {
        "job_id": 17,
        "partner_id": "partner-demo",
        "message_id": "iilp-msg-000001",
        "destination": "demo-receiver",
        "message_type": "invoice.created",
        "timestamp": "2026-11-30T12:00:00+00:00",
        "payload": {"invoiceId": "INV-001"},
    }


def _configure(monkeypatch):
    monkeypatch.setenv(
        "IILP_DESTINATION_ENDPOINTS",
        json.dumps({"demo-receiver": "https://receiver.example.test/iilp/messages"}),
    )
    monkeypatch.setenv("IILP_ALLOWED_DESTINATION_HOSTS", "receiver.example.test")
    monkeypatch.setenv("IILP_DELIVERY_HTTP_TIMEOUT_SECONDS", "8")
    monkeypatch.setenv("IILP_DESTINATION_BEARER_TOKENS", json.dumps({"demo-receiver": "sandbox-secret"}))


def test_send_delivery_uses_stable_idempotency_and_validates_ack(monkeypatch):
    _configure(monkeypatch)
    captured = {}

    def fake_post(url, body, headers, timeout):
        captured.update(url=url, payload=json.loads(body), headers=headers, timeout=timeout)
        return 200, json.dumps({"messageId": "iilp-msg-000001", "status": "accepted"}).encode()

    monkeypatch.setattr(https_adapter, "_post_https", fake_post)
    acknowledgement = https_adapter.send_delivery(_job())
    assert acknowledgement["status"] == "accepted"
    assert captured["url"] == "https://receiver.example.test/iilp/messages"
    assert captured["payload"]["partnerId"] == "partner-demo"
    assert captured["headers"]["Idempotency-Key"]
    assert captured["headers"]["X-IILP-Message-ID"] == "iilp-msg-000001"
    assert captured["headers"]["Authorization"] == "Bearer sandbox-secret"
    assert captured["timeout"] == 8


def test_idempotency_key_is_stable_across_attempts(monkeypatch):
    _configure(monkeypatch)
    keys = []

    def fake_post(url, body, headers, timeout):
        keys.append(headers["Idempotency-Key"])
        return 200, b'{"messageId":"iilp-msg-000001","status":"delivered"}'

    monkeypatch.setattr(https_adapter, "_post_https", fake_post)
    https_adapter.send_delivery(_job())
    retried = {**_job(), "job_id": 999, "attempt": 2}
    https_adapter.send_delivery(retried)
    assert keys[0] == keys[1]


def test_endpoint_must_be_on_exact_deployment_host_allowlist(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setenv("IILP_ALLOWED_DESTINATION_HOSTS", "other.example.test")
    with pytest.raises(https_adapter.AdapterConfigurationError, match="allowlist"):
        https_adapter.send_delivery(_job())


def test_client_cannot_supply_arbitrary_http_destination(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setenv(
        "IILP_DESTINATION_ENDPOINTS",
        json.dumps({"demo-receiver": "http://127.0.0.1:8080/internal"}),
    )
    with pytest.raises(https_adapter.AdapterConfigurationError, match="HTTPS"):
        https_adapter.send_delivery(_job())


def test_non_public_dns_answer_is_rejected(monkeypatch):
    def fake_getaddrinfo(host, port, type):
        return [(2, 1, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(https_adapter.socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(https_adapter.AdapterConfigurationError, match="non-public"):
        https_adapter._public_addresses("receiver.example.test", 443)


def test_provider_acknowledgement_must_match_message_id(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setattr(
        https_adapter,
        "_post_https",
        lambda *args: (200, b'{"messageId":"different-message","status":"accepted"}'),
    )
    with pytest.raises(https_adapter.AdapterDeliveryError, match="does not match"):
        https_adapter.send_delivery(_job())


def test_provider_redirect_is_not_accepted(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setattr(https_adapter, "_post_https", lambda *args: (302, b""))
    with pytest.raises(https_adapter.AdapterDeliveryError, match="HTTP 302"):
        https_adapter.send_delivery(_job())



def test_pinned_connection_uses_validated_ip_and_hostname_for_tls(monkeypatch):
    captured = {}
    raw_socket = object()
    tls_socket = object()

    class FakeContext:
        def wrap_socket(self, raw, server_hostname):
            captured["raw_socket"] = raw
            captured["server_hostname"] = server_hostname
            return tls_socket

    def fake_create_connection(address, timeout):
        captured["address"] = address
        captured["timeout"] = timeout
        return raw_socket

    monkeypatch.setattr(https_adapter.ssl, "create_default_context", lambda: FakeContext())
    monkeypatch.setattr(https_adapter.socket, "create_connection", fake_create_connection)

    connection = https_adapter._PinnedHTTPSConnection(
        "receiver.example.test", "203.0.113.10", 7
    )
    connection.connect()

    assert captured == {
        "address": ("203.0.113.10", 443),
        "timeout": 7,
        "raw_socket": raw_socket,
        "server_hostname": "receiver.example.test",
    }
    assert connection.sock is tls_socket


def test_pinned_connection_closes_raw_socket_when_tls_handshake_fails(monkeypatch):
    raw_socket = type("RawSocket", (), {"closed": False, "close": lambda self: setattr(self, "closed", True)})()

    class FakeContext:
        def wrap_socket(self, raw, server_hostname):
            raise https_adapter.ssl.SSLError("certificate verification failed")

    monkeypatch.setattr(https_adapter.ssl, "create_default_context", lambda: FakeContext())
    monkeypatch.setattr(https_adapter.socket, "create_connection", lambda address, timeout: raw_socket)

    connection = https_adapter._PinnedHTTPSConnection(
        "receiver.example.test", "203.0.113.10", 4
    )
    with pytest.raises(https_adapter.ssl.SSLError):
        connection.connect()
    assert raw_socket.closed


def test_post_https_sends_exact_path_query_and_closes_connection(monkeypatch):
    captured = {}

    class FakeResponse:
        status = 202

        def read(self, limit):
            captured["read_limit"] = limit
            return b'{"ok":true}'

    class FakeConnection:
        def __init__(self, host, address, timeout):
            captured.update(host=host, address=address, timeout=timeout)
            self.closed = False

        def request(self, method, path, body, headers):
            captured.update(method=method, path=path, body=body, headers=headers)

        def getresponse(self):
            return FakeResponse()

        def close(self):
            self.closed = True
            captured["closed"] = True

    monkeypatch.setattr(
        https_adapter, "_public_addresses", lambda host, port: ["203.0.113.10"]
    )
    monkeypatch.setattr(https_adapter, "_PinnedHTTPSConnection", FakeConnection)

    status, body = https_adapter._post_https(
        "https://receiver.example.test/iilp/messages?tenant=demo",
        b'{"messageId":"m-1"}',
        {"Content-Type": "application/json"},
        6,
    )

    assert status == 202
    assert body == b'{"ok":true}'
    assert captured["host"] == "receiver.example.test"
    assert captured["address"] == "203.0.113.10"
    assert captured["timeout"] == 6
    assert captured["method"] == "POST"
    assert captured["path"] == "/iilp/messages?tenant=demo"
    assert captured["body"] == b'{"messageId":"m-1"}'
    assert captured["read_limit"] == 65537
    assert captured["closed"]


def test_post_https_rejects_oversized_provider_response(monkeypatch):
    class FakeResponse:
        status = 200

        def read(self, limit):
            assert limit == 65537
            return b"x" * 65537

    class FakeConnection:
        def __init__(self, host, address, timeout):
            self.closed = False

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResponse()

        def close(self):
            self.closed = True

    instances = []

    def make_connection(*args):
        connection = FakeConnection(*args)
        instances.append(connection)
        return connection

    monkeypatch.setattr(
        https_adapter, "_public_addresses", lambda host, port: ["203.0.113.10"]
    )
    monkeypatch.setattr(https_adapter, "_PinnedHTTPSConnection", make_connection)

    with pytest.raises(
        https_adapter.AdapterDeliveryError, match="exceeds size limit"
    ):
        https_adapter._post_https(
            "https://receiver.example.test/iilp/messages",
            b"{}",
            {},
            5,
        )
    assert instances[0].closed


def _start_real_tls_receiver(tmp_path, monkeypatch, certificate_hostname):
    import http.server
    import socket
    import ssl
    import subprocess
    import threading

    cert = tmp_path / "receiver-cert.pem"
    key = tmp_path / "receiver-key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", f"/CN={certificate_hostname}",
            "-addext", f"subjectAltName=DNS:{certificate_hostname}",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append((self.path, body, self.headers.get("X-IILP-Message-ID")))
            response = json.dumps({
                "messageId": "iilp-msg-000001",
                "status": "delivered",
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    server.socket = server_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    client_context = ssl.create_default_context(cafile=str(cert))
    real_create_connection = socket.create_connection

    def route_validated_test_ip(address, timeout=None, source_address=None):
        host, port = address
        if host == "203.0.113.10":
            return real_create_connection(server.server_address, timeout, source_address)
        return real_create_connection(address, timeout, source_address)

    monkeypatch.setattr(https_adapter, "_HTTPS_PORT", server.server_address[1])
    monkeypatch.setattr(
        https_adapter,
        "_public_addresses",
        lambda host, port: ["203.0.113.10"],
    )
    monkeypatch.setattr(https_adapter.socket, "create_connection", route_validated_test_ip)
    monkeypatch.setattr(https_adapter.ssl, "create_default_context", lambda: client_context)
    return server, thread, received


def test_real_tls_receiver_accepts_valid_hostname_and_returns_ack(tmp_path, monkeypatch):
    server, thread, received = _start_real_tls_receiver(
        tmp_path, monkeypatch, "receiver.example.test"
    )
    try:
        status, body = https_adapter._post_https(
            "https://receiver.example.test/iilp/messages?tenant=integration",
            b'{"messageId":"iilp-msg-000001"}',
            {"Content-Type": "application/json", "X-IILP-Message-ID": "iilp-msg-000001"},
            5,
        )
        assert status == 200
        assert json.loads(body) == {
            "messageId": "iilp-msg-000001",
            "status": "delivered",
        }
        assert len(received) == 1
        assert received[0][0] == "/iilp/messages?tenant=integration"
        assert json.loads(received[0][1])["messageId"] == "iilp-msg-000001"
        assert received[0][2] == "iilp-msg-000001"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_real_tls_receiver_rejects_certificate_for_wrong_hostname(tmp_path, monkeypatch):
    server, thread, received = _start_real_tls_receiver(
        tmp_path, monkeypatch, "wrong.example.test"
    )
    try:
        with pytest.raises(https_adapter.AdapterDeliveryError, match="HTTPS delivery failed"):
            https_adapter._post_https(
                "https://receiver.example.test/iilp/messages",
                b'{"messageId":"iilp-msg-000001"}',
                {"Content-Type": "application/json"},
                5,
            )
        assert received == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_post_https_wraps_connection_refusal_and_closes_connection(monkeypatch):
    class RefusedConnection:
        closed = False

        def request(self, *args, **kwargs):
            raise ConnectionRefusedError("connection refused")

        def close(self):
            self.closed = True

    connection = RefusedConnection()
    monkeypatch.setattr(
        https_adapter, "_public_addresses", lambda host, port: ["203.0.113.10"]
    )
    monkeypatch.setattr(
        https_adapter, "_PinnedHTTPSConnection", lambda *args: connection
    )

    with pytest.raises(https_adapter.AdapterDeliveryError, match="HTTPS delivery failed"):
        https_adapter._post_https(
            "https://receiver.example.test/iilp/messages", b"{}", {}, 3
        )
    assert connection.closed


def test_post_https_wraps_socket_timeout_and_closes_connection(monkeypatch):
    class TimedOutConnection:
        closed = False

        def request(self, *args, **kwargs):
            raise https_adapter.socket.timeout("timed out")

        def close(self):
            self.closed = True

    connection = TimedOutConnection()
    monkeypatch.setattr(
        https_adapter, "_public_addresses", lambda host, port: ["203.0.113.10"]
    )
    monkeypatch.setattr(
        https_adapter, "_PinnedHTTPSConnection", lambda *args: connection
    )

    with pytest.raises(https_adapter.AdapterDeliveryError, match="HTTPS delivery failed"):
        https_adapter._post_https(
            "https://receiver.example.test/iilp/messages", b"{}", {}, 2
        )
    assert connection.closed
