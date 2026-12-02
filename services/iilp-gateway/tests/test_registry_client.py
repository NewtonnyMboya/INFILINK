import base64
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from registry_client import (
    RegistryVerificationError,
    load_pinned_registry_keys,
    verify_signed_registry_record,
)


@pytest.fixture
def signed_response():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    now = datetime.now(timezone.utc)
    record = {
        "record_version": 1,
        "service_id": "svc-test",
        "canonical_address": "iilp://infilink/payments.ke",
        "partner_id": "partner-test",
        "service_name": "Payments",
        "service_type": "api",
        "protocol_versions": ["IILP/1"],
        "status": "active",
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=30)).isoformat(),
        "key_id": "registry-key-2026a",
    }
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {
        "envelope": {
            "record": record,
            "signature": base64.b64encode(private.sign(canonical.encode())).decode(),
            "key_id": "registry-key-2026a",
            "public_key": base64.b64encode(public).decode(),
            "algorithm": "Ed25519",
        },
        "keyring": {"registry-key-2026a": base64.b64encode(public).decode()},
        "now": now + timedelta(seconds=1),
    }


def test_verifies_record_using_only_out_of_band_pinned_key(signed_response):
    # A bogus response-embedded key must not affect verification.
    signed_response["envelope"]["public_key"] = base64.b64encode(b"x" * 32).decode()
    result = verify_signed_registry_record(
        signed_response["envelope"], signed_response["keyring"], now=signed_response["now"]
    )
    assert result["canonical_address"] == "iilp://infilink/payments.ke"


def test_rejects_key_published_inside_untrusted_envelope(signed_response):
    with pytest.raises(RegistryVerificationError, match="not in the pinned trust store"):
        verify_signed_registry_record(signed_response["envelope"], {}, now=signed_response["now"])


def test_rejects_tampered_record(signed_response):
    signed_response["envelope"]["record"]["service_name"] = "Attacker"
    with pytest.raises(RegistryVerificationError, match="signature verification failed"):
        verify_signed_registry_record(
            signed_response["envelope"], signed_response["keyring"], now=signed_response["now"]
        )


def test_rejects_unknown_key_id_even_when_envelope_contains_public_key(signed_response):
    signed_response["envelope"]["key_id"] = "attacker-key"
    signed_response["envelope"]["record"]["key_id"] = "attacker-key"
    with pytest.raises(RegistryVerificationError, match="not in the pinned trust store"):
        verify_signed_registry_record(
            signed_response["envelope"], signed_response["keyring"], now=signed_response["now"]
        )


def test_rejects_expired_record(signed_response):
    with pytest.raises(RegistryVerificationError, match="expired"):
        verify_signed_registry_record(
            signed_response["envelope"], signed_response["keyring"],
            now=signed_response["now"] + timedelta(days=31),
        )


def test_rejects_suspended_or_revoked_record(signed_response):
    signed_response["envelope"]["record"]["status"] = "retired"
    canonical = json.dumps(
        signed_response["envelope"]["record"], sort_keys=True,
        separators=(",", ":"), ensure_ascii=True,
    )
    # Even a valid signature over a retired record must not resolve.
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    signed_response["envelope"]["signature"] = base64.b64encode(private.sign(canonical.encode())).decode()
    signed_response["keyring"]["registry-key-2026a"] = base64.b64encode(public).decode()
    with pytest.raises(RegistryVerificationError, match="not active"):
        verify_signed_registry_record(
            signed_response["envelope"], signed_response["keyring"], now=signed_response["now"]
        )


def test_keyring_rejects_malformed_or_empty_configuration():
    with pytest.raises(RegistryVerificationError):
        load_pinned_registry_keys("{}")
    with pytest.raises(RegistryVerificationError):
        load_pinned_registry_keys('{"bad-key":"not-base64!"}')


def test_key_rotation_overlap_accepts_old_and_new_pinned_keys(signed_response):
    # Keeping both IDs in the pinned keyring allows a controlled overlap window.
    overlap = dict(signed_response["keyring"])
    overlap["registry-key-2026b"] = overlap["registry-key-2026a"]
    assert verify_signed_registry_record(
        signed_response["envelope"], overlap, now=signed_response["now"]
    )["key_id"] == "registry-key-2026a"

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]