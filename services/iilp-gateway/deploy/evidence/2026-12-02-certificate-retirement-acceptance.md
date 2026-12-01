# IILP certificate retirement acceptance — 2026-12-02

## Scope

Extended the mutual-TLS certificate rotation test to cover the retirement phase after a CA change. The test uses ephemeral test-only keys and certificates and a local TLS receiver; no production trust material is used.

## Acceptance sequence

1. Generate independent old and replacement CA roots and client certificates.
2. Start the receiver with a dual-CA trust bundle and verify both old and replacement client certificates complete a real mTLS handshake.
3. Restart the receiver with a trust context containing only the replacement CA.
4. Verify the old client certificate is rejected during the TLS handshake.
5. Verify the replacement client certificate continues to complete the handshake and receive HTTP 200.

## Related existing coverage

- `tests/test_federation_process.py::test_independent_gateway_process_mtls_persistence_duplicate_and_revocation` covers a separate sender process, receiver persistence across restart, same-ID duplicate delivery, and peer revocation preventing subsequent inbox writes.
- `tests/test_federation_adapter.py` includes a lost-acknowledgement scenario where the receiver commits its inbox row, the first acknowledgement is dropped, and the retry receives a duplicate acknowledgement while the inbox retains one row.

## Evidence boundary

This is local automated TLS/process acceptance, not a live independent-host staging rehearsal. It does not prove production CA issuance, Nginx reload behavior on deployed hosts, certificate distribution, public DNS, or production readiness. The two-host canary remains a separate promotion gate.
