import importlib
from datetime import datetime, timezone

from fastapi.testclient import TestClient

import app as gateway


def setup_client(tmp_path, monkeypatch):
    monkeypatch.setattr(gateway, "DB_PATH", str(tmp_path / "test.sqlite3"))
    monkeypatch.setattr(gateway, "ADMIN_KEY", "A" * 48)
    monkeypatch.setattr(gateway, "TOKEN_PEPPER", "P" * 48)
    gateway.init_db()
    return TestClient(gateway.app)


def register(client, partner_id, name):
    response = client.post(
        "/api/iilp/v1/partners",
        headers={"Authorization": "Bearer " + "A" * 48},
        json={"partner_id": partner_id, "display_name": name},
    )
    assert response.status_code == 201
    return response.json()["api_token"]


def test_partner_message_is_private_and_revocable(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    token_a = register(client, "partner-a", "Partner A")
    token_b = register(client, "partner-b", "Partner B")

    message = {
        "messageId": "message-0001",
        "destination": "infilink-core",
        "messageType": "invoice.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "payload": {"invoice": "INV-1"},
    }
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    accepted = client.post("/api/iilp/v1/partner/messages", headers=headers_a, json=message)
    assert accepted.status_code == 201
    assert accepted.json()["partner_id"] == "partner-a"

    duplicate = client.post("/api/iilp/v1/partner/messages", headers=headers_a, json=message)
    assert duplicate.status_code == 409

    own = client.get("/api/iilp/v1/partner/messages", headers=headers_a)
    other = client.get("/api/iilp/v1/partner/messages", headers=headers_b)
    assert len(own.json()["messages"]) == 1
    assert other.json()["messages"] == []

    revoked = client.post(
        "/api/iilp/v1/partners/partner-a/revoke",
        headers={"Authorization": "Bearer " + "A" * 48},
    )
    assert revoked.status_code == 200
    denied = client.get("/api/iilp/v1/partner/messages", headers=headers_a)
    assert denied.status_code == 401


def test_admin_authentication_required(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    response = client.get("/api/iilp/v1/partners")
    assert response.status_code == 401


def test_health_is_public(tmp_path, monkeypatch):
    client = setup_client(tmp_path, monkeypatch)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
