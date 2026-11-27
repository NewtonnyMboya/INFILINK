import hashlib
import hmac
import unittest
from sentinel.app import verify_hmac

class HMACTest(unittest.TestCase):
    def test_valid_signature(self):
        secret, body, ts = "test-only-secret", b'{"event":"ping"}', "1700000000"
        sig = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        self.assertTrue(verify_hmac(ts, body, sig, secret, now=1700000000))

    def test_tampered_body_rejected(self):
        secret, ts = "test-only-secret", "1700000000"
        sig = hmac.new(secret.encode(), ts.encode() + b".original", hashlib.sha256).hexdigest()
        self.assertFalse(verify_hmac(ts, b"tampered", sig, secret, now=1700000000))

    def test_expired_timestamp_rejected(self):
        self.assertFalse(verify_hmac("1", b"x", "00", "secret", now=9999))

    def test_missing_secret_rejected(self):
        self.assertFalse(verify_hmac("1700000000", b"x", "00", "", now=1700000000))

if __name__ == "__main__":
    unittest.main()

    def test_event_allowlist_and_schema_are_documented(self):
        from sentinel.app import ALLOWED_EVENT_TYPES, ALLOWED_OUTCOMES
        self.assertIn("message.signature", ALLOWED_EVENT_TYPES)
        self.assertIn("partner.revoked", ALLOWED_EVENT_TYPES)
        self.assertNotIn("arbitrary.command", ALLOWED_EVENT_TYPES)
        self.assertIn("rejected", ALLOWED_OUTCOMES)
