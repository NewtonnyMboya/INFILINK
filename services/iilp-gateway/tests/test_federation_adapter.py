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
