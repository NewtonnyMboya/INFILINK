"""Independent client-side verification for signed IILP registry responses.

The public key embedded in a resolver response is informational only. Trust is
established exclusively by the caller-supplied, out-of-band pinned keyring.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
from datetime import datetime, timezone
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from naming import IILPNameError, parse_iilp_name


class RegistryVerificationError(ValueError):
    """Raised when a signed registry response cannot be trusted."""


def load_pinned_registry_keys(value: str | None = None) -> dict[str, str]:
    """Load key-id -> base64 raw Ed25519 public key from protected client config.

    The JSON mapping must be provisioned out-of-band. Never populate it from a
    resolver response or an unauthenticated key-discovery endpoint.
    """
    raw = os.getenv("IILP_REGISTRY_TRUSTED_PUBLIC_KEYS", "") if value is None else value
    if not raw:
        raise RegistryVerificationError("No pinned IILP registry trust keys are configured.")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RegistryVerificationError("Pinned registry keyring is not valid JSON.") from exc
    if not isinstance(parsed, dict) or not parsed:
        raise RegistryVerificationError("Pinned registry keyring must be a non-empty object.")
    keys: dict[str, str] = {}
    for key_id, encoded in parsed.items():
        if (not isinstance(key_id, str) or not key_id or len(key_id) > 96
                or not isinstance(encoded, str)):
            raise RegistryVerificationError("Pinned registry keyring entry is invalid.")
        try:
            public_bytes = base64.b64decode(encoded, validate=True)
            if len(public_bytes) != 32:
                raise ValueError("wrong key length")
            Ed25519PublicKey.from_public_bytes(public_bytes)
        except (binascii.Error, ValueError) as exc:
            raise RegistryVerificationError(f"Pinned public key {key_id!r} is invalid.") from exc
        keys[key_id] = encoded
    return keys


def verify_signed_registry_record(
    envelope: Mapping[str, Any],
    trusted_keys: Mapping[str, str] | None = None,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify signature, key pin, namespace, lifecycle status and expiry.

    The envelope's `public_key` field is deliberately ignored. A caller must
    supply a keyring installed through a trusted, out-of-band channel.
    """
    if not isinstance(envelope, Mapping):
        raise RegistryVerificationError("Signed registry envelope must be an object.")
    record = envelope.get("record")
    key_id = envelope.get("key_id")
    signature = envelope.get("signature")
    algorithm = envelope.get("algorithm")
    if not isinstance(record, dict) or not isinstance(key_id, str) or not isinstance(signature, str):
        raise RegistryVerificationError("Signed registry envelope is incomplete.")
    if algorithm != "Ed25519" or record.get("key_id") != key_id:
        raise RegistryVerificationError("Registry signing algorithm or key identifier mismatch.")

    keyring = dict(trusted_keys) if trusted_keys is not None else load_pinned_registry_keys()
    encoded_key = keyring.get(key_id)
    if not encoded_key:
        raise RegistryVerificationError("Registry signing key is not in the pinned trust store.")
    try:
        public_bytes = base64.b64decode(encoded_key, validate=True)
        signature_bytes = base64.b64decode(signature, validate=True)
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(
            signature_bytes, canonical.encode("utf-8")
        )
    except (InvalidSignature, binascii.Error, ValueError, TypeError) as exc:
        raise RegistryVerificationError("Registry record signature verification failed.") from exc

    if record.get("status") != "active":
        raise RegistryVerificationError("Registry record is not active.")
    try:
        address = record["canonical_address"]
        issued_text = record["issued_at"]
        expires_text = record["expires_at"]
        if not all(isinstance(value, str) for value in (address, issued_text, expires_text)):
            raise ValueError("name and validity timestamps must be strings")
        parsed_name = parse_iilp_name(address)
        issued_at = datetime.fromisoformat(issued_text.replace("Z", "+00:00"))
        expires_at = datetime.fromisoformat(expires_text.replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError, AttributeError, IILPNameError) as exc:
        raise RegistryVerificationError("Registry record name or validity timestamps are invalid.") from exc
    if parsed_name.canonical != record["canonical_address"]:
        raise RegistryVerificationError("Registry record address is not canonical.")
    reference_time = now or datetime.now(timezone.utc)
    if reference_time.tzinfo is None:
        reference_time = reference_time.replace(tzinfo=timezone.utc)
    if issued_at.tzinfo is None or expires_at.tzinfo is None:
        raise RegistryVerificationError("Registry record timestamps must include a timezone.")
    if issued_at > reference_time:
        raise RegistryVerificationError("Registry record is not yet valid.")
    if expires_at <= reference_time or expires_at <= issued_at:
        raise RegistryVerificationError("Registry record has expired or has an invalid validity window.")
    return dict(record)

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]