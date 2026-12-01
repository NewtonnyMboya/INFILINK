"""Route-aware dispatcher for local adapters and authenticated federation peers."""
from __future__ import annotations

import importlib
import os

from federation_adapter import send_delivery as send_federated_delivery


class RoutingAdapterConfigurationError(RuntimeError):
    pass


def _load_adapter(setting: str):
    value = os.environ.get(setting, "").strip()
    if not value or ":" not in value:
        raise RoutingAdapterConfigurationError(f"Set {setting}=module:function for the selected route")
    module_name, function_name = value.split(":", 1)
    function = getattr(importlib.import_module(module_name), function_name, None)
    if not callable(function):
        raise RoutingAdapterConfigurationError(f"Configured {setting} is not callable")
    return function


def send_delivery(job: dict):
    route_kind = job.get("route_kind", "local")
    if route_kind == "federated":
        return send_federated_delivery(job)
    if route_kind != "local":
        raise RoutingAdapterConfigurationError("Unknown persisted IILP route kind")
    return _load_adapter("IILP_DELIVERY_ADAPTER")(job)
