"""mTLS + signed transport adapter for IILP gateway-to-gateway delivery.

The worker's destination key is a registered remote gateway ID. Endpoint URLs,
peer credentials and client certificate material are trusted deployment secrets.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import secrets
import socket
import ssl
import time
from urllib.parse import urlsplit


class FederationConfigurationError(RuntimeError):
    pass


class FederationDeliveryError(RuntimeError):
    pass


class _PinnedMTLSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, address: str, timeout: float, context: ssl.SSLContext, port: int = 443):
        super().__init__(host, port=port, timeout=timeout, context=context)
        self.address = address

    def connect(self):
        raw = socket.create_connection((self.address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _resolve_public(host: str) -> list[str]:
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FederationConfigurationError("Federation peer hostname could not be resolved") from exc
    addresses = sorted({record[4][0] for record in records})
    if not addresses or any(not ipaddress.ip_address(item).is_global for item in addresses):
        raise FederationConfigurationError("Federation peer must resolve only to public addresses")
    return addresses


def _post_mtls(url: str, body: bytes, headers: dict[str, str], timeout: float,
               ca_file: str, cert_file: str, key_file: str,
               path: str = "/api/iilp/v1/federation/messages") -> tuple[int, bytes]:
    parsed = urlsplit(url)
    host = parsed.hostname
    if (parsed.scheme != "https" or not host or parsed.username is not None
            or parsed.password is not None or parsed.port not in (None, 443)
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise FederationConfigurationError("Federation endpoint must be a clean HTTPS origin on port 443")
    if path not in {"/api/iilp/v1/federation/messages", "/api/iilp/v1/federation/handshake"}:
        raise FederationConfigurationError("Federation request path is not approved")
    context = ssl.create_default_context(cafile=ca_file)
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    last_error = None
    for address in _resolve_public(host):
        connection = _PinnedMTLSConnection(host, address, timeout, context)
        try:
            connection.request("POST", path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read(65537)
            if len(payload) > 65536:
                raise FederationDeliveryError("Remote gateway acknowledgement exceeds size limit")
            return response.status, payload
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            last_error = exc
        finally:
            connection.close()
    raise FederationDeliveryError("mTLS federation delivery failed") from last_error


def send_delivery(job: dict) -> dict:
    """Deliver a worker job to an approved gateway and validate its receipt."""
    try:
        endpoints = json.loads(os.environ.get("IILP_FEDERATION_ENDPOINTS", "{}"))
        credentials = json.loads(os.environ.get("IILP_FEDERATION_PEER_TOKENS", "{}"))
    except json.JSONDecodeError as exc:
        raise FederationConfigurationError("Federation endpoint and token maps must be valid JSON") from exc
    if not isinstance(endpoints, dict) or not isinstance(credentials, dict):
        raise FederationConfigurationError("Federation endpoint and token maps must be JSON objects")
    gateway_id = os.environ.get("IILP_GATEWAY_ID", "").strip()
    destination = job.get("destination")
    endpoint = endpoints.get(destination)
    token = credentials.get(destination)
    if not gateway_id or not isinstance(destination, str) or not isinstance(endpoint, str):
        raise FederationConfigurationError("No local gateway identity or approved peer endpoint is configured")
    if not isinstance(token, str) or len(token) < 32:
        raise FederationConfigurationError("No valid outbound credential is configured for this peer")
    ca_file = os.environ.get("IILP_FEDERATION_CA_FILE", "")
    cert_file = os.environ.get("IILP_FEDERATION_CLIENT_CERT_FILE", "")
    key_file = os.environ.get("IILP_FEDERATION_CLIENT_KEY_FILE", "")
    if not all(os.path.isfile(path) for path in (ca_file, cert_file, key_file)):
        raise FederationConfigurationError("Federation CA, client certificate and private key files are required")
    try:
        timeout = float(os.environ.get("IILP_FEDERATION_TIMEOUT_SECONDS", "10"))
    except ValueError as exc:
        raise FederationConfigurationError("Federation timeout must be numeric") from exc
    if not 1 <= timeout <= 60:
        raise FederationConfigurationError("Federation timeout must be between 1 and 60 seconds")
    payload = {
        "source_gateway_id": gateway_id,
        "partner_id": job["partner_id"],
        "messageId": job["message_id"],
        "messageType": job["message_type"],
        "timestamp": job["timestamp"],
        "payload": job["payload"],
    }
    if job.get("logical_address"):
        payload["logicalAddress"] = job["logical_address"]
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    timestamp = str(int(time.time()))
    nonce = secrets.token_urlsafe(24)
    canonical = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + body
    signature = hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()
    headers = {
        "Content-Type": "application/json", "Accept": "application/json",
        "Authorization": "Bearer " + token,
        "X-IILP-Timestamp": timestamp, "X-IILP-Nonce": nonce,
        "X-IILP-Signature": signature,
        "Idempotency-Key": hashlib.sha256((gateway_id + "\n" + job["message_id"]).encode()).hexdigest(),
    }
    status, response_body = _post_mtls(endpoint, body, headers, timeout, ca_file, cert_file, key_file)
    if status not in (200, 202):
        raise FederationDeliveryError(f"Remote gateway returned HTTP {status}")
    try:
        ack = json.loads(response_body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise FederationDeliveryError("Remote gateway acknowledgement is invalid JSON") from exc
    if not isinstance(ack, dict) or ack.get("messageId") != job["message_id"] or ack.get("status") != "accepted":
        raise FederationDeliveryError("Remote gateway acknowledgement does not match the message")
    return ack


def probe_peer(gateway_id: str) -> dict:
    """Perform a signed, identity-correlated mTLS handshake with one approved peer."""
    started = time.monotonic()
    try:
        endpoints = json.loads(os.environ.get("IILP_FEDERATION_ENDPOINTS", "{}"))
        credentials = json.loads(os.environ.get("IILP_FEDERATION_PEER_TOKENS", "{}"))
        if not isinstance(endpoints, dict) or not isinstance(credentials, dict):
            raise FederationConfigurationError("Federation endpoint and token maps must be JSON objects")
        local_id = os.environ.get("IILP_GATEWAY_ID", "").strip()
        endpoint = endpoints.get(gateway_id)
        token = credentials.get(gateway_id)
        if not local_id or not isinstance(endpoint, str) or not isinstance(token, str) or len(token) < 32:
            raise FederationConfigurationError("Peer endpoint, local identity and outbound credential are required")
        ca_file = os.environ.get("IILP_FEDERATION_CA_FILE", "")
        cert_file = os.environ.get("IILP_FEDERATION_CLIENT_CERT_FILE", "")
        key_file = os.environ.get("IILP_FEDERATION_CLIENT_KEY_FILE", "")
        if not all(os.path.isfile(item) for item in (ca_file, cert_file, key_file)):
            raise FederationConfigurationError("Federation CA, client certificate and private key files are required")
        try:
            timeout = float(os.environ.get("IILP_FEDERATION_TIMEOUT_SECONDS", "10"))
        except ValueError as exc:
            raise FederationConfigurationError("Federation timeout must be numeric") from exc
        if not 1 <= timeout <= 60:
            raise FederationConfigurationError("Federation timeout must be between 1 and 60 seconds")
        payload = {"gateway_id": local_id, "protocol_version": "1.0"}
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        timestamp = str(int(time.time()))
        nonce = secrets.token_urlsafe(24)
        canonical = timestamp.encode() + b"\n" + nonce.encode() + b"\n" + body
        signature = hmac.new(token.encode(), canonical, hashlib.sha256).hexdigest()
        headers = {"Content-Type": "application/json", "Accept": "application/json",
                   "Authorization": "Bearer " + token, "X-IILP-Timestamp": timestamp,
                   "X-IILP-Nonce": nonce, "X-IILP-Signature": signature}
        status, response_body = _post_mtls(
            endpoint, body, headers, timeout, ca_file, cert_file, key_file,
            path="/api/iilp/v1/federation/handshake")
        latency = round((time.monotonic() - started) * 1000, 3)
        if status in (401, 403):
            state = "authentication_failed"
        elif status != 200:
            state = "unhealthy"
        else:
            try:
                ack = json.loads(response_body)
            except (json.JSONDecodeError, UnicodeDecodeError):
                ack = None
            valid = (isinstance(ack, dict) and ack.get("status") == "authenticated"
                     and ack.get("gateway_id") == gateway_id
                     and ack.get("peer_gateway_id") == local_id
                     and ack.get("protocol_version") == "1.0"
                     and "signed-handshake" in ack.get("capabilities", []))
            state = "healthy" if valid else "unhealthy"
        return {"status": state, "latency_ms": latency}
    except FederationConfigurationError:
        return {"status": "configuration_error", "latency_ms": None}
    except (TimeoutError, socket.timeout):
        return {"status": "timeout", "latency_ms": round((time.monotonic() - started) * 1000, 3)}
    except ssl.SSLError:
        return {"status": "tls_error", "latency_ms": round((time.monotonic() - started) * 1000, 3)}
    except (OSError, http.client.HTTPException, FederationDeliveryError):
        return {"status": "unreachable", "latency_ms": round((time.monotonic() - started) * 1000, 3)}

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]