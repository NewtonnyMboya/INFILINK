"""Strict outbound HTTPS adapter for approved IILP destinations.

Configuration is supplied only by the worker's trusted deployment environment:
IILP_DESTINATION_ENDPOINTS is a JSON object mapping opaque destination keys to
HTTPS URLs, and IILP_ALLOWED_DESTINATION_HOSTS is a comma-separated exact-host
allowlist. Client messages never supply URLs.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import socket
import ssl
from urllib.parse import urlsplit


class AdapterConfigurationError(RuntimeError):
    """The deployment has not configured a safe destination."""


class AdapterDeliveryError(RuntimeError):
    """The downstream endpoint did not provide a valid acknowledgement."""


def _public_addresses(host: str, port: int) -> list[str]:
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise AdapterConfigurationError("Destination hostname could not be resolved") from exc
    addresses = sorted({record[4][0] for record in records})
    if not addresses:
        raise AdapterConfigurationError("Destination hostname has no addresses")
    for value in addresses:
        address = ipaddress.ip_address(value)
        if not address.is_global:
            raise AdapterConfigurationError("Destination resolves to a non-public address")
    return addresses


_HTTPS_PORT = 443


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a validated IP while retaining hostname-based TLS verification."""

    def __init__(self, host: str, address: str, timeout: float):
        super().__init__(host, port=_HTTPS_PORT, timeout=timeout, context=ssl.create_default_context())
        self._validated_address = address

    def connect(self):
        raw = socket.create_connection((self._validated_address, _HTTPS_PORT), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _post_https(url: str, body: bytes, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
    parsed = urlsplit(url)
    host = parsed.hostname
    if not host:
        raise AdapterConfigurationError("Destination URL has no hostname")
    addresses = _public_addresses(host, _HTTPS_PORT)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    last_error = None
    for address in addresses:
        connection = _PinnedHTTPSConnection(host, address, timeout)
        try:
            connection.request("POST", path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read(65537)
            if len(payload) > 65536:
                raise AdapterDeliveryError("Provider acknowledgement exceeds size limit")
            # No redirect handling: 3xx is treated as a failed delivery.
            return response.status, payload
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            last_error = exc
        finally:
            connection.close()
    raise AdapterDeliveryError("HTTPS delivery failed") from last_error


def send_delivery(job: dict) -> dict:
    """Send one leased outbox job and return only after validating its ack."""
    try:
        endpoints = json.loads(os.environ.get("IILP_DESTINATION_ENDPOINTS", "{}"))
    except json.JSONDecodeError as exc:
        raise AdapterConfigurationError("IILP_DESTINATION_ENDPOINTS must be valid JSON") from exc
    if not isinstance(endpoints, dict):
        raise AdapterConfigurationError("IILP_DESTINATION_ENDPOINTS must be a JSON object")
    endpoint = endpoints.get(job.get("destination"))
    if not isinstance(endpoint, str):
        raise AdapterConfigurationError("No HTTPS endpoint is configured for this destination")
    parsed = urlsplit(endpoint)
    try:
        endpoint_port = parsed.port
    except ValueError as exc:
        raise AdapterConfigurationError("Destination URL contains an invalid port") from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or endpoint_port not in (None, 443)
        or parsed.fragment
    ):
        raise AdapterConfigurationError("Destination must be a credential-free HTTPS URL on port 443")
    allowed_hosts = {
        item.strip().lower().rstrip(".")
        for item in os.environ.get("IILP_ALLOWED_DESTINATION_HOSTS", "").split(",")
        if item.strip()
    }
    host = parsed.hostname.lower().rstrip(".")
    if not allowed_hosts or host not in allowed_hosts:
        raise AdapterConfigurationError("Destination hostname is not on the deployment allowlist")
    try:
        timeout = float(os.environ.get("IILP_DELIVERY_HTTP_TIMEOUT_SECONDS", "10"))
    except ValueError as exc:
        raise AdapterConfigurationError("HTTPS timeout must be numeric") from exc
    if not 1 <= timeout <= 60:
        raise AdapterConfigurationError("HTTPS timeout must be between 1 and 60 seconds")

    message_id = job.get("message_id")
    partner_id = job.get("partner_id")
    if not isinstance(message_id, str) or not isinstance(partner_id, str):
        raise AdapterDeliveryError("Outbox job identity is invalid")
    payload = {
        "messageId": message_id,
        "partnerId": partner_id,
        "messageType": job["message_type"],
        "timestamp": job["timestamp"],
        "payload": job["payload"],
    }
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    idempotency_key = hashlib.sha256(
        (partner_id + "\n" + message_id).encode("utf-8")
    ).hexdigest()
    try:
        credentials = json.loads(os.environ.get("IILP_DESTINATION_BEARER_TOKENS", "{}"))
    except json.JSONDecodeError as exc:
        raise AdapterConfigurationError("IILP_DESTINATION_BEARER_TOKENS must be valid JSON") from exc
    if not isinstance(credentials, dict):
        raise AdapterConfigurationError("IILP_DESTINATION_BEARER_TOKENS must be a JSON object")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Idempotency-Key": idempotency_key,
        "X-IILP-Message-ID": message_id,
    }
    bearer = credentials.get(job["destination"])
    if bearer is not None:
        if not isinstance(bearer, str) or not bearer or "\r" in bearer or "\n" in bearer:
            raise AdapterConfigurationError("Destination bearer credential is invalid")
        headers["Authorization"] = "Bearer " + bearer
    status_code, response_body = _post_https(
        endpoint,
        body,
        headers,
        timeout,
    )
    if status_code < 200 or status_code >= 300:
        raise AdapterDeliveryError(f"Provider returned HTTP {status_code}")
    try:
        acknowledgement = json.loads(response_body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise AdapterDeliveryError("Provider acknowledgement is not valid JSON") from exc
    if (
        not isinstance(acknowledgement, dict)
        or acknowledgement.get("messageId") != message_id
        or acknowledgement.get("status") not in ("accepted", "delivered")
    ):
        raise AdapterDeliveryError("Provider acknowledgement does not match the IILP message")
    return acknowledgement
