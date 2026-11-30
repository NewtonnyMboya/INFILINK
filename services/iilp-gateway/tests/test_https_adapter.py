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
