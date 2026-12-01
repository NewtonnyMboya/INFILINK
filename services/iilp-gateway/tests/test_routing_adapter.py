import pytest

import routing_adapter


def test_local_route_uses_configured_local_delivery_adapter(monkeypatch):
    calls = []
    monkeypatch.setenv("IILP_DELIVERY_ADAPTER", "test_local_adapter:send")
    monkeypatch.setattr(routing_adapter, "_load_adapter", lambda setting: lambda job: calls.append((setting, job)) or {"ack": True})
    job = {"route_kind": "local", "message_id": "local-0001"}
    assert routing_adapter.send_delivery(job) == {"ack": True}
    assert calls == [("IILP_DELIVERY_ADAPTER", job)]


def test_federated_route_uses_authenticated_federation_adapter(monkeypatch):
    calls = []
    monkeypatch.setattr(routing_adapter, "send_federated_delivery", lambda job: calls.append(job) or {"ack": True})
    job = {"route_kind": "federated", "message_id": "federated-0001"}
    assert routing_adapter.send_delivery(job) == {"ack": True}
    assert calls == [job]


def test_unknown_route_kind_is_rejected():
    with pytest.raises(routing_adapter.RoutingAdapterConfigurationError, match="Unknown persisted"):
        routing_adapter.send_delivery({"route_kind": "unexpected"})
